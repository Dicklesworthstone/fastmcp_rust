//! A native client and real modern server share one application runtime.

#![cfg(unix)]
#![recursion_limit = "512"]
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
use fastmcp_rust::{
    AsyncStdioClient, AsyncStdioRequestEvent, AsyncStdioSubscriptionEvent, ClientInfo, CoreResult,
    Cx, McpContext, McpRequestCancellation, McpResult, SubscriptionFilter, create_native_pipe,
    json, modern, tool,
};

#[tool]
async fn native_client_echo(ctx: &McpContext, value: String) -> McpResult<String> {
    assert!(ctx.cx().blocking_pool_handle().is_none());
    asupersync::runtime::yield_now().await;
    ctx.checkpoint()?;
    Ok(value)
}

#[test]
fn public_async_stdio_client_calls_real_server_and_shares_subscription_ingress() {
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        assert!(cx.blocking_pool_handle().is_none());
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                let (server_input, client_output) = create_native_pipe(&cx).unwrap();
                let (client_input, server_output) = create_native_pipe(&cx).unwrap();
                let stopped = Arc::new(AtomicBool::new(false));
                let server_stopped = Arc::clone(&stopped);
                let mut serving = cx
                    .spawn(move |server_cx| async move {
                        modern::ServerBuilder::new("native-client-peer", "1")
                            .tool(NativeClientEcho)
                            .on_shutdown(move || server_stopped.store(true, Ordering::Release))
                            .build()
                            .serve_stdio_io(&server_cx, server_input, server_output)
                            .await
                    })
                    .unwrap();
                let builder: modern::AsyncStdioClientBuilder =
                    AsyncStdioClient::builder(ClientInfo {
                        name: "public-native-client".to_owned(),
                        version: "1".to_owned(),
                    });
                let mut client: fastmcp_rust::prelude::AsyncStdioClient = builder
                    .connect_stdio_io(&cx, client_input, client_output)
                    .await
                    .unwrap();
                let live = McpRequestCancellation::new();
                let mut subscription = client
                    .subscribe(&cx, &live, SubscriptionFilter::default())
                    .await
                    .unwrap();
                let mut first = client
                .execute_core(
                    &cx,
                    &live,
                    "tools/call",
                    json!({
                        "name":"native_client_echo", "arguments":{"value":"first native response"}
                    }),
                )
                .await
                .unwrap();
                let mut second = client
                .execute_core(
                    &cx,
                    &live,
                    "tools/call",
                    json!({
                        "name":"native_client_echo", "arguments":{"value":"second native response"}
                    }),
                )
                .await
                .unwrap();
                // Choose the second owner first. The shared receive driver must
                // retain the first owner's result and the listener acknowledgement.
                for (execution, expected) in [
                    (&mut second, "second native response"),
                    (&mut first, "first native response"),
                ] {
                    let result = loop {
                        match client.next_event(&cx, &live, execution).await.unwrap() {
                            Some(AsyncStdioRequestEvent::Result(result)) => break *result,
                            Some(AsyncStdioRequestEvent::Notification(_)) => {}
                            None => panic!("native request ended without its result"),
                        }
                    };
                    assert!(matches!(result, CoreResult::Final(_)));
                    let wire: serde_json::Value =
                        serde_json::from_str(&result.encode().unwrap()).unwrap();
                    assert_eq!(wire["content"], json!([{"type":"text", "text":expected}]));
                }
                assert!(matches!(
                    client
                        .next_subscription_event(&cx, &live, &mut subscription)
                        .await
                        .unwrap(),
                    Some(AsyncStdioSubscriptionEvent::Acknowledged { .. }),
                ));
                drop(subscription);
                let tools = client.list_tools(&cx, &live, None).await.unwrap();
                assert!(tools.encode().unwrap().contains("native_client_echo"));
                client.close(&cx).unwrap();
                serving.join(&cx).await.unwrap().unwrap();
                assert!(stopped.load(Ordering::Acquire));
                assert!(cx.checkpoint().is_ok());
            },
        ))
        .await
        .expect("native client and server must complete on their caller runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}
