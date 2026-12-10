//! Caller-driven observation for an initialized exact-2024 WebSocket.

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite};
use fastmcp_client::WebSocketClient;
use fastmcp_core::{McpRequestCancellation, McpResult};
use fastmcp_protocol::SubscriptionFilter;

use crate::{
    WatchControl, WatchEnd, WatchOutput, operation_failure, selected_legacy_watch_notification,
    validate_legacy_watch_capabilities, watch_remaining,
};

pub(super) async fn execute<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    filter: SubscriptionFilter,
    control: &mut WatchControl,
    output: &mut WatchOutput,
) -> McpResult<WatchEnd>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Admit the whole selection before the first subscription side effect.
    // The CLI never resolves or fetches resource URIs.
    validate_legacy_watch_capabilities(client.session().server_capabilities(), &filter)?;
    for uri in filter.resource_subscriptions.iter().flatten() {
        control
            .wait(cx, async {
                client.subscribe_resource(cx, uri).await.map_err(|error| {
                    operation_failure(error, "legacy watch resource subscription was not admitted")
                })
            })
            .await?;
    }
    output.legacy_ready(cx, control.budget, &filter)?;
    let cancellation = McpRequestCancellation::new();
    loop {
        let notification = control
            .wait(cx, async {
                client.poll_legacy_notification(cx, Some(&cancellation)).await.map_err(|error| {
                    operation_failure(
                        error,
                        "legacy WebSocket watch ended before its event limit; observation is incomplete",
                    )
                })
            })
            .await?;
        if let Some(notification) = notification
            && selected_legacy_watch_notification(&filter, &notification)
            && let Some(end) = output.observe_legacy(cx, control.budget, &notification)?
        {
            return Ok(end);
        }
        // Discarded valid categories do not consume the event allowance, but
        // they do consume the original observation budget and yield the caller.
        watch_remaining(cx, control.budget)?;
        asupersync::runtime::yield_now().await;
    }
}
