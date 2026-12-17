//! Exact-2024 native proxy request ownership and reverse callbacks.

mod idle;

use super::*;
use fastmcp_client::ReverseRequestHandlers;
use fastmcp_core::{McpLogLevel, NotificationSender, ProgressReporter};
use fastmcp_protocol::{CoreResult, JsonRpcRequest, LegacyCoreResult};

use crate::proxy::{ProxyClient, ProxyUpstreamAdapter, ProxyUpstreamBinding};

async fn connect(
    cx: &Cx,
    handlers: ReverseRequestHandlers,
) -> (
    ProxyClient,
    ProxyWebSocketClient<VirtualTcpStream>,
    AsyncWsServerTransport<VirtualTcpStream>,
) {
    let (io, peer_io) = VirtualTcpStream::pair(
        "127.0.0.1:45301".parse().unwrap(),
        "127.0.0.1:45302".parse().unwrap(),
    );
    let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
    peer.send(
        cx,
        &JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(1),
            json!({
                "protocolVersion": "2024-11-05", "capabilities": {
                    "tools": {}, "resources": {"subscribe": true},
                },
                "serverInfo": {"name": "legacy-peer", "version": "1"},
            }),
        )),
    )
    .await
    .unwrap();
    let native = WebSocketClient::connect_with_reverse_request_handlers_with_cx(
        cx,
        ClientProtocolPlan::websocket(ProtocolPolicy::LegacyOnly),
        ClientInfo {
            name: "gateway".to_owned(),
            version: "1".to_owned(),
        },
        ClientCapabilities::default(),
        handlers,
        AsyncWsClientTransport::from_upgraded(io),
    )
    .await
    .unwrap();
    for expected in ["initialize", "notifications/initialized"] {
        let JsonRpcMessage::Request(request) = peer.recv(cx).await.unwrap() else {
            panic!("expected exact-2024 lifecycle request");
        };
        assert_eq!(request.method, expected);
    }
    let backend = ProxyWebSocketClient::new(native).unwrap();
    let proxy = ProxyClient::from_backend_with_upstream_binding(
        backend.clone(),
        ProxyUpstreamBinding {
            era: ProtocolEra::Legacy2024,
            adapter: ProxyUpstreamAdapter::LegacyWebSocket,
            policy: ProtocolPolicy::LegacyOnly,
            configuration_generation: 7,
        },
        "2024-11-05",
    )
    .unwrap();
    (proxy, backend, peer)
}

#[derive(Default)]
struct Progress {
    values: StdMutex<Vec<String>>,
    cancellation: Option<McpRequestCancellation>,
}

impl NotificationSender for Progress {
    fn send_progress(&self, value: f64, _total: Option<f64>, _message: Option<&str>) {
        self.values.lock().unwrap().push(value.to_string());
        if let Some(cancellation) = &self.cancellation {
            cancellation.cancel();
        }
    }
}

async fn progress(peer: &mut AsyncWsServerTransport<VirtualTcpStream>, cx: &Cx, value: u64) {
    peer.send(
        cx,
        &JsonRpcMessage::Request(JsonRpcRequest::notification(
            "notifications/progress",
            Some(json!({"progressToken": "legacy-progress", "progress": value})),
        )),
    )
    .await
    .unwrap();
}

async fn result(peer: &mut AsyncWsServerTransport<VirtualTcpStream>, cx: &Cx, id: i64) {
    peer.send(
        cx,
        &JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(id),
            json!({"content": []}),
        )),
    )
    .await
    .unwrap();
}

#[test]
fn legacy_proxy_progress_streams_and_cancelled_response_cannot_complete_next_call() {
    run(|cx| async move {
        let (proxy, backend, mut peer) = connect(&cx, ReverseRequestHandlers::new()).await;
        let capture = Arc::new(Progress::default());
        let context = McpContext::new(cx.clone(), 1).with_progress_reporter(
            ProgressReporter::with_marker(json!("legacy-progress"), capture.clone()),
        );
        for value in 1..=80 {
            progress(&mut peer, &cx, value).await;
        }
        progress(&mut peer, &cx, 80).await;
        progress(&mut peer, &cx, 1).await;
        result(&mut peer, &cx, 2).await;
        assert!(matches!(
            proxy
                .call_tool_typed_async(&context, "echo", json!({}))
                .await
                .unwrap(),
            CoreResult::Legacy(LegacyCoreResult::ToolsCall(_))
        ));
        let observed = capture.values.lock().unwrap().clone();
        assert_eq!(observed.len(), 80);
        assert_eq!(observed.first().map(String::as_str), Some("1"));
        assert_eq!(observed.last().map(String::as_str), Some("80"));
        let JsonRpcMessage::Request(request) = peer.recv(&cx).await.unwrap() else {
            panic!("expected tool request");
        };
        assert_eq!(request.id, Some(RequestId::Number(2)));
        assert_eq!(
            request.params.unwrap()["_meta"],
            json!({"progressToken": "legacy-progress"})
        );

        let cancelled = McpContext::new(cx.clone(), 2);
        let capture = Arc::new(Progress {
            values: StdMutex::new(Vec::new()),
            cancellation: Some(cancelled.request_cancellation().clone()),
        });
        let cancelled = cancelled.with_progress_reporter(ProgressReporter::with_marker(
            json!("legacy-progress"),
            capture,
        ));
        progress(&mut peer, &cx, 1).await;
        let error = proxy
            .call_tool_typed_async(&cancelled, "echo", json!({}))
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        for expected in ["tools/call", "notifications/cancelled"] {
            let JsonRpcMessage::Request(request) = peer.recv(&cx).await.unwrap() else {
                panic!("expected request or cancellation");
            };
            assert_eq!(request.method, expected);
            if expected == "notifications/cancelled" {
                assert_eq!(request.params.unwrap()["requestId"], json!(3));
            }
        }
        result(&mut peer, &cx, 3).await;
        result(&mut peer, &cx, 4).await;
        assert!(matches!(
            proxy
                .call_tool_typed_async(&McpContext::new(cx.clone(), 3), "echo", json!({}))
                .await
                .unwrap(),
            CoreResult::Legacy(LegacyCoreResult::ToolsCall(_))
        ));
        let JsonRpcMessage::Request(next) = peer.recv(&cx).await.unwrap() else {
            panic!("expected next request, without a repeated cancellation");
        };
        assert_eq!(next.id, Some(RequestId::Number(4)));
        assert!(cx.checkpoint().is_ok());
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn legacy_proxy_progress_refuses_rounding_before_emitting_a_notification() {
    run(|cx| async move {
        let capture = Arc::new(Progress::default());
        let context = McpContext::new(cx, 1).with_progress_reporter(ProgressReporter::with_marker(
            json!("legacy-progress"),
            capture.clone(),
        ));
        for source in [
            r#"{"progressToken":"legacy-progress","progress":1.0}"#,
            r#"{"progressToken":"legacy-progress","progress":9007199254740992,"total":9007199254740992}"#,
        ] {
            forward_legacy_progress(&context, serde_json::from_str(source).unwrap()).unwrap();
        }
        assert_eq!(
            *capture.values.lock().unwrap(),
            ["1".to_owned(), "9007199254740992".to_owned()]
        );
        for source in [
            r#"{"progressToken":"legacy-progress","progress":9007199254740993}"#,
            r#"{"progressToken":"legacy-progress","progress":-9007199254740993}"#,
            r#"{"progressToken":"legacy-progress","progress":1,"total":9007199254740993}"#,
        ] {
            let error = forward_legacy_progress(&context, serde_json::from_str(source).unwrap())
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert_eq!(capture.values.lock().unwrap().len(), 2);
        }
    });
}

#[test]
fn legacy_proxy_keeps_configured_reverse_callbacks_and_refuses_cross_era_requests() {
    run(|cx| async move {
        let callbacks = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&callbacks);
        let handlers = ReverseRequestHandlers::new().with_roots_list(move |caller, _, _| {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                caller
                    .checkpoint()
                    .map_err(|_| McpError::request_cancelled())?;
                calls.fetch_add(1, Ordering::AcqRel);
                serde_json::from_value(json!({"roots": [{"uri": "file:///workspace"}]}))
                    .map_err(McpError::from)
            })
        });
        let (proxy, mut backend, mut peer) = connect(&cx, handlers).await;
        // This peer offers tools but no logging capability. Request logging
        // must not turn the tool call into an unsupported logging/setLevel.
        let context = McpContext::new(cx.clone(), 1).with_min_log_level(Some(McpLogLevel::Info));
        let params = json!({"_meta": FinalRequestMeta::new(ClientCapabilities::default())});
        let wrong_era =
            CoreRequest::decode(ProtocolEra::Modern2026, "tools/list", Some(&params)).unwrap();
        assert!(
            backend
                .prepare_parameters(&context, wrong_era, false)
                .is_err()
        );
        assert!(!backend.supports_catalog_listener().unwrap());
        #[cfg(feature = "tasks")]
        {
            assert!(!backend.supports_final_tasks_relay().unwrap());
            assert!(
                backend
                    .prepare_native_websocket_tasks_core_request()
                    .is_err()
            );
        }
        let mut peer_task = cx
            .spawn(move |peer_cx| async move {
                let JsonRpcMessage::Request(request) = peer.recv(&peer_cx).await.unwrap() else {
                    panic!("expected the first admitted tool call");
                };
                assert_eq!(request.id, Some(RequestId::Number(2)));
                assert_eq!(request.method, "tools/call");
                assert!(request.params.as_ref().unwrap().get("_meta").is_none());
                let reverse_id = RequestId::String("upstream-roots".to_owned());
                peer.send(
                    &peer_cx,
                    &JsonRpcMessage::Request(JsonRpcRequest::new(
                        "roots/list",
                        Some(json!({})),
                        reverse_id.clone(),
                    )),
                )
                .await
                .unwrap();
                let JsonRpcMessage::Response(response) = peer.recv(&peer_cx).await.unwrap() else {
                    panic!("the configured roots callback must answer before the tool result");
                };
                assert_eq!(response.id, Some(reverse_id));
                assert!(response.error.is_none());
                assert_eq!(
                    response.result.unwrap()["roots"][0]["uri"],
                    "file:///workspace"
                );
                result(&mut peer, &peer_cx, 2).await;
                peer
            })
            .unwrap();
        assert!(matches!(
            proxy
                .call_tool_typed_async(&context, "echo", json!({}))
                .await
                .unwrap(),
            CoreResult::Legacy(LegacyCoreResult::ToolsCall(_))
        ));
        let _peer = peer_task.join(&cx).await.unwrap();
        assert_eq!(callbacks.load(Ordering::Acquire), 1);
        backend.close(&cx).await.unwrap();
    });
}
