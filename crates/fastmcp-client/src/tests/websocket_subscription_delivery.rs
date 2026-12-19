//! Detached owners drain only their admitted queue and retain native cleanup.

use super::*;

struct ExpiryDeliveryObserver {
    owner: std::sync::Mutex<WebSocketCatalogSubscriptionOwner>,
    context: Cx,
    cancellation: McpRequestCancellation,
    ready: std::sync::Mutex<Vec<McpResult<StdioSubscriptionEvent>>>,
}

impl ExpiryDeliveryObserver {
    fn observe(self: &Arc<Self>) {
        let waker = std::task::Waker::from(Arc::clone(self));
        let mut task_cx = std::task::Context::from_waker(&waker);
        let result = self.owner.lock().unwrap().poll_next_event(
            &self.context,
            &self.cancellation,
            &mut task_cx,
        );
        if let Poll::Ready(result) = result {
            self.ready.lock().unwrap().push(result);
        }
    }
}

impl std::task::Wake for ExpiryDeliveryObserver {
    fn wake(self: Arc<Self>) {
        self.observe();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.observe();
    }
}

#[test]
fn websocket_owned_expiry_publishes_only_settled_control_outcomes_to_reentrant_observers() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for completion in ["commit", "fail", "drop"] {
            let (io, mut peer_io) = async_websocket_pair();
            let probe = Arc::new(WebSocketWriteProbe::default());
            write_server_text_frame(&mut peer_io, &raw_modern_discovery_source("1")).await;
            let mut client = ClientBuilder::new()
                .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
                .connect_websocket_with_cx(
                    &cx,
                    AsyncWsClientTransport::from_upgraded(WebSocketWriteProbeIo {
                        inner: io,
                        probe: Arc::clone(&probe),
                        active: false,
                    }),
                )
                .await
                .unwrap();
            let owner = client
                .open_owned_subscriptions_listener(
                    &cx,
                    websocket_catalog_test_filter(),
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            write_server_text_frame(
                &mut peer_io,
                &websocket_subscription_test_ack(2, serde_json::json!({"toolsListChanged":true})),
            )
            .await;
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap(),
                StdioSubscriptionEvent::Acknowledged(_)
            ));
            let mut core = Box::pin(client.list_tools(&cx, None));
            assert!(
                std::future::poll_fn(|task_cx| Poll::Ready(core.as_mut().poll(task_cx)))
                    .await
                    .is_pending()
            );
            let mut peer = Some(AsyncWsServerTransport::from_upgraded(peer_io));
            for expected in [SERVER_DISCOVER_METHOD, "subscriptions/listen", "tools/list"] {
                let JsonRpcMessage::Request(request) =
                    peer.as_mut().unwrap().recv(&cx).await.unwrap()
                else {
                    panic!("expected native request");
                };
                assert_eq!(request.method, expected);
            }
            // Make the original committed listen expired without asking its
            // detached owner to cancel it. An unrelated inbound frame lets
            // the native RPC driver observe expiry while its slot is installed.
            update_websocket_delivery(&owner.delivery, |state| state.lifetime.idle = cx.now());
            probe.arm(0x1, 1, false);
            peer.as_mut().unwrap().send(&cx, &serde_json::from_str(
                r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":99}}}"#,
            ).unwrap()).await.unwrap();
            std::future::poll_fn(|task_cx| {
                assert!(core.as_mut().poll(task_cx).is_pending());
                if probe.started.load(Ordering::Acquire)
                    && probe.accepted.lock().unwrap().len() == 1
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            let observer = Arc::new(ExpiryDeliveryObserver {
                owner: std::sync::Mutex::new(owner),
                context: cx.clone(),
                cancellation: McpRequestCancellation::new(),
                ready: std::sync::Mutex::new(Vec::new()),
            });
            observer.observe();
            assert!(observer.ready.lock().unwrap().is_empty());

            if completion == "drop" {
                drop(core);
                assert!(
                    observer.ready.lock().unwrap().is_empty(),
                    "dropping the in-flight send cannot publish its provisional timeout"
                );
                let _ = client.close(&cx).await;
            } else {
                if completion == "fail" {
                    drop(peer.take());
                } else {
                    peer.as_mut()
                        .unwrap()
                        .send(
                            &cx,
                            &JsonRpcMessage::Response(JsonRpcResponse::success(
                                RequestId::Number(3),
                                async_modern_tools_list_result(),
                            )),
                        )
                        .await
                        .unwrap();
                }
                probe.release();
                let core_result = asupersync::time::timeout(cx.now(), Duration::from_secs(2), core)
                    .await
                    .unwrap();
                assert_eq!(core_result.is_ok(), completion == "commit");
            }
            // Publication invokes this observer synchronously. It probes the
            // queue even during nested connection close, before the outer
            // cancellation send can return its eventual failure.
            let error = {
                let mut ready = observer.ready.lock().unwrap();
                assert_eq!(ready.len(), 1);
                ready.pop().unwrap().unwrap_err()
            };
            if completion == "commit" {
                assert_eq!(
                    error.data,
                    Some(serde_json::json!({"timeoutSource":"idle"}))
                );
                assert!(!client.closed);
                let JsonRpcMessage::Request(control) =
                    peer.as_mut().unwrap().recv(&cx).await.unwrap()
                else {
                    panic!("expected committed listener cancellation");
                };
                assert_eq!(control.method, "notifications/cancelled");
                assert_eq!(control.params.unwrap()["requestId"], 2);
            } else {
                assert_eq!(error.code, McpErrorCode::InternalError);
                assert!(
                    error.data.is_none(),
                    "a failed or dropped control must not expose provisional idle expiry"
                );
                assert!(client.closed);
            }
            let _ = client.close(&cx).await;
        }
    });
}

#[test]
fn websocket_owned_queue_preserves_order_validates_raw_terminal_and_rejects_stale_owner() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for valid_terminal_id in [true, false] {
            let (mut client, mut peer_io) = websocket_subscription_test_client(
                &cx,
                SubscriptionTimeoutPolicy::default(),
                false,
                false,
            )
            .await;
            let filter = websocket_catalog_test_filter();
            let mut owner = client
                .open_owned_subscriptions_listener(
                    &cx,
                    filter.clone(),
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            write_server_text_frame(
                &mut peer_io,
                &websocket_subscription_test_ack(2, serde_json::json!({"toolsListChanged":true})),
            )
            .await;
            write_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"revision":1,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}"#,
            )
            .await;
            let terminal = if valid_terminal_id {
                websocket_subscription_test_terminal(2)
            } else {
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":99}}}"#.to_owned()
            };
            write_server_text_frame(&mut peer_io, &terminal).await;
            write_server_text_frame(
                &mut peer_io,
                &serde_json::to_string(&JsonRpcResponse::success(
                    RequestId::Number(3),
                    async_modern_tools_list_result(),
                ))
                .unwrap(),
            )
            .await;
            client.list_tools(&cx, None).await.unwrap();

            // Selection happened in the ordinary receive owner. Later caller
            // cancellation cannot replace the selected peer terminal, and
            // draining requires neither another read nor a mutable client.
            let cancelled = McpRequestCancellation::new();
            cancelled.cancel();
            assert!(matches!(
                owner.try_next_event(&cx, &cancelled).unwrap(),
                Some(StdioSubscriptionEvent::Acknowledged(accepted)) if accepted == filter
            ));
            assert!(matches!(
                owner.try_next_event(&cx, &cancelled).unwrap(),
                Some(StdioSubscriptionEvent::Notification(
                    ServerNotification::ToolsListChanged(_)
                ))
            ));
            let terminal = owner.try_next_event(&cx, &cancelled);
            if valid_terminal_id {
                assert!(matches!(
                    terminal.unwrap(),
                    Some(StdioSubscriptionEvent::Terminal)
                ));
            } else {
                assert_eq!(terminal.unwrap_err().code, McpErrorCode::InvalidRequest);
            }
            assert_eq!(
                owner
                    .try_next_event(&cx, &McpRequestCancellation::new())
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest,
            );

            let mut replacement = client
                .open_owned_subscriptions_listener(
                    &cx,
                    filter,
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            write_server_text_frame(
                &mut peer_io,
                &websocket_subscription_test_ack(4, serde_json::json!({"toolsListChanged":true})),
            )
            .await;
            write_server_text_frame(
                &mut peer_io,
                &serde_json::to_string(&JsonRpcResponse::success(
                    RequestId::Number(5),
                    async_modern_tools_list_result(),
                ))
                .unwrap(),
            )
            .await;
            client.list_tools(&cx, None).await.unwrap();
            let live = McpRequestCancellation::new();
            assert_eq!(
                owner.try_next_event(&cx, &live).unwrap_err().code,
                McpErrorCode::InvalidRequest
            );
            assert!(matches!(
                replacement.try_next_event(&cx, &live).unwrap(),
                Some(StdioSubscriptionEvent::Acknowledged(_))
            ));
            assert!(
                client
                    .poll_subscription_event(&cx, &live)
                    .await
                    .unwrap()
                    .is_none(),
                "the native reader shares the owner's already-consumed acknowledgement cursor"
            );
            client.close(&cx).await.unwrap();
        }
    });
}

#[test]
fn websocket_owned_catalog_preserves_selected_outcome_on_producer_drop() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let complete = websocket_subscription_test_terminal(2);
        let rejected = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"refused"}}"#;
        let teardown =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}"#;
        for (terminal, close) in [
            (Some(complete.as_str()), false),
            (Some(rejected), false),
            (Some(teardown), false),
            (None, false),
            (Some(complete.as_str()), true),
        ] {
            let (mut client, mut peer) = websocket_subscription_test_client(
                &cx,
                SubscriptionTimeoutPolicy::default(),
                false,
                false,
            )
            .await;
            let filter = websocket_catalog_test_filter();
            let mut owner = client
                .open_owned_subscriptions_listener(
                    &cx,
                    filter.clone(),
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            let ack =
                websocket_subscription_test_ack(2, serde_json::json!({"toolsListChanged":true}));
            write_server_text_frame(&mut peer, &ack).await;
            write_server_text_frame(
                &mut peer,
                r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}"#,
            )
            .await;
            if let Some(terminal) = terminal {
                write_server_text_frame(&mut peer, terminal).await;
            }
            let reply = websocket_cache_test_response(3, "tools/list", "sibling", None, "private");
            write_server_text_frame(&mut peer, &reply).await;
            let tools = client.list_tools(&cx, None).await.unwrap();
            assert!(tools.encode().unwrap().contains("sibling"));
            assert_eq!(client.final_result_cache_stats().invalidations, 1);
            if close {
                client.close(&cx).await.unwrap();
            }
            drop(client);

            let cancelled = McpRequestCancellation::new();
            cancelled.cancel();
            let first = owner.try_next_event(&cx, &cancelled);
            if terminal.is_none() || close {
                assert_eq!(first.unwrap_err().code, McpErrorCode::InternalError);
            } else {
                assert!(matches!(
                    first.unwrap(),
                    Some(StdioSubscriptionEvent::Acknowledged(accepted)) if accepted == filter
                ));
                assert!(matches!(
                    owner.try_next_event(&cx, &cancelled).unwrap(),
                    Some(StdioSubscriptionEvent::Notification(
                        ServerNotification::ToolsListChanged(_)
                    ))
                ));
                let last = owner.try_next_event(&cx, &cancelled);
                if terminal == Some(rejected) {
                    let error = last.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InvalidParams);
                    assert_eq!(error.message, "refused");
                } else {
                    assert!(matches!(
                        last.unwrap(),
                        Some(StdioSubscriptionEvent::Terminal)
                    ));
                }
            }
            assert_eq!(
                owner.try_next_event(&cx, &cancelled).unwrap_err().code,
                McpErrorCode::InvalidRequest
            );
        }
    });
}

#[test]
fn websocket_owned_catalog_refuses_malformed_or_early_success_before_sibling_rpc() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for acknowledged in [false, true] {
            let (mut client, mut peer) = websocket_subscription_test_client(
                &cx,
                SubscriptionTimeoutPolicy::default(),
                false,
                false,
            )
            .await;
            let mut owner = client
                .open_owned_subscriptions_listener(
                    &cx,
                    websocket_catalog_test_filter(),
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            let terminal = if acknowledged {
                let filter = serde_json::json!({"toolsListChanged":true});
                write_server_text_frame(&mut peer, &websocket_subscription_test_ack(2, filter))
                    .await;
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete"}}"#.to_owned()
            } else {
                websocket_subscription_test_terminal(2)
            };
            write_server_text_frame(&mut peer, &terminal).await;
            let reply = websocket_cache_test_response(3, "tools/list", "sibling", None, "private");
            write_server_text_frame(&mut peer, &reply).await;
            let error = client.list_tools(&cx, None).await.unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert!(client.closed && client.close_settled);
            assert_eq!(client.final_result_cache_stats().fills, 0);
            assert_eq!(
                owner
                    .try_next_event(&cx, &McpRequestCancellation::new())
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );
        }
    });
}

#[cfg(feature = "tasks")]
#[test]
fn websocket_owned_task_terminal_isolated_from_rpc_and_retained_on_producer_drop() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for inner_id in [3, 2] {
            let (mut client, mut peer) = websocket_subscription_test_client(
                &cx,
                SubscriptionTimeoutPolicy::default(),
                true,
                false,
            )
            .await;
            let mut catalog = client
                .open_owned_subscriptions_listener(
                    &cx,
                    websocket_catalog_test_filter(),
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            let filter = serde_json::json!({"taskIds":["job-a"]});
            let mut tasks = client
                .open_owned_final_task_subscription_listener(
                    &cx,
                    serde_json::from_value(filter.clone()).unwrap(),
                    websocket_explicit_tasks_test_metadata(),
                )
                .await
                .unwrap();
            write_server_text_frame(
                &mut peer,
                &websocket_subscription_test_ack(2, serde_json::json!({"toolsListChanged":true})),
            )
            .await;
            write_server_text_frame(&mut peer, &websocket_subscription_test_ack(3, filter)).await;
            write_server_text_frame(&mut peer, websocket_subscription_test_task_event()).await;
            // A conflicting inner ID names the live catalog. Only the outer
            // ID may route the response, even when both owners outlive I/O.
            let terminal = serde_json::json!({
                "jsonrpc":"2.0","id":3,"result":{
                    "resultType":"complete",
                    "_meta":{"io.modelcontextprotocol/subscriptionId":inner_id},
                }
            });
            write_server_text_frame(&mut peer, &terminal.to_string()).await;
            write_server_text_frame(&mut peer, &websocket_subscription_test_terminal(2)).await;
            let reply = websocket_cache_test_response(4, "tools/list", "sibling", None, "private");
            write_server_text_frame(&mut peer, &reply).await;
            let tools = client.list_tools(&cx, None).await.unwrap();
            assert!(tools.encode().unwrap().contains("sibling"));
            drop(client);

            let cancelled = McpRequestCancellation::new();
            cancelled.cancel();
            assert!(matches!(
                tasks.try_next_event(&cx, &cancelled).unwrap(),
                Some(StdioTaskSubscriptionEvent::Acknowledged(_))
            ));
            assert!(matches!(
                tasks.try_next_event(&cx, &cancelled).unwrap(),
                Some(StdioTaskSubscriptionEvent::Notification(event))
                    if event.params.task.base().task_id.as_str() == "job-a"
            ));
            let outcome = tasks.try_next_event(&cx, &cancelled);
            if inner_id == 3 {
                assert!(matches!(
                    outcome.unwrap(),
                    Some(StdioTaskSubscriptionEvent::Terminal)
                ));
            } else {
                let error = outcome.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert!(error.message.contains("terminal ID"));
            }
            assert!(matches!(
                catalog.try_next_event(&cx, &cancelled).unwrap(),
                Some(StdioSubscriptionEvent::Acknowledged(_))
            ));
            assert!(matches!(
                catalog.try_next_event(&cx, &cancelled).unwrap(),
                Some(StdioSubscriptionEvent::Terminal)
            ));
        }
    });
}

#[test]
fn websocket_owned_queue_retains_receipt_deadlines_and_waits_for_selected_cleanup() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for cancelled in [false, true] {
            let policy =
                SubscriptionTimeoutPolicy::new(Duration::from_millis(100), Duration::from_secs(2))
                    .unwrap();
            let (mut client, mut peer_io) =
                websocket_subscription_test_client(&cx, policy, false, false).await;
            let mut owner = client
                .open_owned_subscriptions_listener(
                    &cx,
                    websocket_catalog_test_filter(),
                    FinalRequestMeta::new(ClientCapabilities::default()),
                )
                .await
                .unwrap();
            write_server_text_frame(
                &mut peer_io,
                &websocket_subscription_test_ack(2, serde_json::json!({"toolsListChanged":true})),
            )
            .await;
            write_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}"#,
            )
            .await;
            write_server_text_frame(
                &mut peer_io,
                &serde_json::to_string(&JsonRpcResponse::success(
                    RequestId::Number(3),
                    async_modern_tools_list_result(),
                ))
                .unwrap(),
            )
            .await;
            client.list_tools(&cx, None).await.unwrap();
            let original_deadlines = inspect_websocket_delivery(&owner.delivery, |state| {
                (state.lifetime.idle, state.lifetime.absolute)
            });
            asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            let cancellation = McpRequestCancellation::new();
            assert!(matches!(
                owner.try_next_event(&cx, &cancellation).unwrap(),
                Some(StdioSubscriptionEvent::Acknowledged(_))
            ));
            assert_eq!(
                inspect_websocket_delivery(&owner.delivery, |state| (
                    state.lifetime.idle,
                    state.lifetime.absolute
                )),
                original_deadlines,
                "queued delivery never extends receipt-time lifetime",
            );
            if cancelled {
                cancellation.cancel();
            } else {
                asupersync::time::sleep(cx.now(), Duration::from_millis(120)).await;
            }
            assert!(owner.try_next_event(&cx, &cancellation).unwrap().is_none());
            inspect_websocket_delivery(&owner.delivery, |state| {
                assert!(state.cleanup_pending);
                assert!(state.pending_notifications.is_empty());
                assert_eq!(
                    (state.lifetime.idle, state.lifetime.absolute),
                    original_deadlines
                );
            });

            // An ordinary request services the selected cancellation without
            // consuming this owner's retained terminal error.
            write_server_text_frame(
                &mut peer_io,
                &serde_json::to_string(&JsonRpcResponse::success(
                    RequestId::Number(4),
                    async_modern_tools_list_result(),
                ))
                .unwrap(),
            )
            .await;
            client.list_tools(&cx, None).await.unwrap();
            let error = owner.try_next_event(&cx, &cancellation).unwrap_err();
            if cancelled {
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
            } else {
                assert_eq!(
                    error.data,
                    Some(serde_json::json!({"timeoutSource":"idle"}))
                );
            }
            assert!(!client.closed);
            let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
            for expected in [
                SERVER_DISCOVER_METHOD,
                "subscriptions/listen",
                "tools/list",
                "notifications/cancelled",
                "tools/list",
            ] {
                let JsonRpcMessage::Request(request) = peer.recv(&cx).await.unwrap() else {
                    panic!("expected native request");
                };
                assert_eq!(request.method, expected);
                if expected == "notifications/cancelled" {
                    assert_eq!(request.params.unwrap()["requestId"], 2);
                }
            }
            client.close(&cx).await.unwrap();
        }
    });
}

#[cfg(feature = "tasks")]
async fn interrupted_listener_client(
    cx: &Cx,
    interrupted: &Cx,
    writes: usize,
) -> (
    WebSocketClient<StalledCancellationWriteIo>,
    asupersync::net::tcp::VirtualTcpStream,
) {
    let (mut io, mut peer) = stalled_cancellation_async_websocket_pair();
    io.text_frames_before_stall = writes;
    io.cancel_listener_on_response_read = Some(interrupted.clone());
    let mut discovery = async_modern_discovery_result();
    discovery["capabilities"] =
        serde_json::json!({"extensions": {"io.modelcontextprotocol/tasks": {}}});
    let response = JsonRpcResponse::success(RequestId::Number(1), discovery);
    write_server_text_frame(&mut peer, &serde_json::to_string(&response).unwrap()).await;
    let client = ClientBuilder::new()
        .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
        .connect_websocket_with_cx(cx, AsyncWsClientTransport::from_upgraded(io))
        .await
        .unwrap();
    (client, peer)
}

#[cfg(feature = "tasks")]
fn owned_task_filter() -> SubscriptionFilter {
    serde_json::from_value(serde_json::json!({"taskIds":["job-a"]})).unwrap()
}

#[cfg(feature = "tasks")]
#[test]
fn websocket_owned_terminal_precedes_sibling_cleanup_during_rpc_and_cache_drain() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for warm in [false, true] {
            for rejected in [false, true] {
                let sibling = cx
                    .open_child_region(asupersync::cx::child_region::ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                // The fourth write is either the cold RPC or the second
                // listen after priming the cache. A hit must send no RPC.
                let (mut client, mut peer) =
                    interrupted_listener_client(&cx, sibling.cx(), 4).await;
                let mut owner = client
                    .open_owned_subscriptions_listener(
                        &cx,
                        websocket_catalog_test_filter(),
                        FinalRequestMeta::new(ClientCapabilities::default()),
                    )
                    .await
                    .unwrap();
                let filter = serde_json::json!({"toolsListChanged":true});
                write_server_text_frame(&mut peer, &websocket_subscription_test_ack(2, filter))
                    .await;
                let live = McpRequestCancellation::new();
                let ack = client.next_subscription_event(&cx, &live).await.unwrap();
                assert!(matches!(ack, StdioSubscriptionEvent::Acknowledged(_)));
                if warm {
                    let reply =
                        websocket_cache_test_response(3, "tools/list", "warm", None, "private");
                    write_server_text_frame(&mut peer, &reply).await;
                    let tools = client.list_tools(&cx, None).await.unwrap();
                    assert!(tools.encode().unwrap().contains("warm"));
                    assert_eq!(client.final_result_cache_stats().fills, 1);
                }
                client
                    .open_final_task_subscription_listener(sibling.cx(), owned_task_filter())
                    .await
                    .unwrap();
                let terminal = if rejected {
                    r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"refused"}}"#
                        .to_owned()
                } else {
                    websocket_subscription_test_terminal(2)
                };
                write_server_text_frame(&mut peer, &terminal).await;
                let error = asupersync::time::timeout(
                    cx.now(),
                    Duration::from_secs(2),
                    client.list_tools(&cx, None),
                )
                .await
                .unwrap()
                .unwrap_err();
                assert!(sibling.cx().is_cancel_requested());
                assert!(client.closed);
                assert_eq!(error.message, "Request timed out");
                assert_eq!(client.final_result_cache_stats().hits, 0);
                assert_eq!(client.next_id, 5);
                drop(client);
                let result = owner.try_next_event(&cx, &live);
                if rejected {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InvalidParams);
                    assert_eq!(error.message, "refused");
                } else {
                    assert!(matches!(
                        result.unwrap(),
                        Some(StdioSubscriptionEvent::Terminal)
                    ));
                }
                sibling.close().await.unwrap();
            }
        }
    });
}

#[cfg(feature = "tasks")]
fn listener_terminals() -> [String; 2] {
    [
        websocket_subscription_test_terminal(2),
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}"#
            .to_owned(),
    ]
}

#[cfg(feature = "tasks")]
async fn read_listener_terminal(
    cx: &Cx,
    client: &mut WebSocketClient<StalledCancellationWriteIo>,
    task: bool,
) -> McpResult<bool> {
    let live = McpRequestCancellation::new();
    asupersync::time::timeout(cx.now(), Duration::from_secs(2), async {
        if task {
            client
                .next_final_task_subscription_event(cx, &live)
                .await
                .map(|event| matches!(event, StdioTaskSubscriptionEvent::Terminal))
        } else {
            client
                .next_subscription_event(cx, &live)
                .await
                .map(|event| matches!(event, StdioSubscriptionEvent::Terminal))
        }
    })
    .await
    .unwrap()
}

#[cfg(feature = "tasks")]
async fn drive_listener_terminal(
    cx: &Cx,
    task: bool,
    terminal: &str,
    cancel_target: bool,
) -> McpResult<bool> {
    let interrupted = cx
        .open_child_region(asupersync::cx::child_region::ChildRegionSpec::inherit())
        .await
        .unwrap();
    let (target, sibling) = if cancel_target {
        (interrupted.cx(), cx)
    } else {
        (cx, interrupted.cx())
    };
    let (mut client, mut peer) = interrupted_listener_client(cx, interrupted.cx(), 3).await;
    let live = McpRequestCancellation::new();
    // Acknowledge the target before the third write arms cancellation.
    if task {
        client
            .open_final_task_subscription_listener(target, owned_task_filter())
            .await
            .unwrap();
        let ack = websocket_subscription_test_ack(2, serde_json::json!({"taskIds":["job-a"]}));
        write_server_text_frame(&mut peer, &ack).await;
        assert!(matches!(
            client
                .next_final_task_subscription_event(cx, &live)
                .await
                .unwrap(),
            StdioTaskSubscriptionEvent::Acknowledged(_)
        ));
        client
            .open_subscriptions_listener(sibling, websocket_catalog_test_filter())
            .await
            .unwrap();
    } else {
        client
            .open_subscriptions_listener(target, websocket_catalog_test_filter())
            .await
            .unwrap();
        let ack = websocket_subscription_test_ack(2, serde_json::json!({"toolsListChanged":true}));
        write_server_text_frame(&mut peer, &ack).await;
        assert!(matches!(
            client.next_subscription_event(cx, &live).await.unwrap(),
            StdioSubscriptionEvent::Acknowledged(_)
        ));
        client
            .open_final_task_subscription_listener(sibling, owned_task_filter())
            .await
            .unwrap();
    }
    write_server_text_frame(&mut peer, terminal).await;
    let outcome = read_listener_terminal(cx, &mut client, task).await;
    assert!(interrupted.cx().is_cancel_requested());
    assert_eq!(client.closed, cancel_target);
    // An interrupted target retains its cleanup error for the next read.
    // For an interrupted sibling, this read drives its pending cleanup.
    let interrupted_task = if cancel_target { task } else { !task };
    let cleanup = read_listener_terminal(cx, &mut client, interrupted_task)
        .await
        .unwrap_err();
    assert_eq!(cleanup.code, McpErrorCode::InternalError);
    assert_eq!(cleanup.message, "Request timed out");
    assert!(client.closed);
    drop(client);
    interrupted.close().await.unwrap();
    outcome
}

#[cfg(feature = "tasks")]
#[test]
fn websocket_listener_reads_preserve_their_terminal_before_sibling_cleanup() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for task in [false, true] {
            for terminal in listener_terminals() {
                let result = drive_listener_terminal(&cx, task, &terminal, false).await;
                assert!(result.unwrap(), "the received terminal must be delivered");
            }
        }
    });
}

#[cfg(feature = "tasks")]
#[test]
fn websocket_listener_terminal_cannot_displace_its_own_cancellation() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for task in [false, true] {
            for terminal in listener_terminals() {
                let result = drive_listener_terminal(&cx, task, &terminal, true).await;
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InternalError);
                assert_eq!(error.message, "Request timed out");
            }
        }
    });
}

async fn queue_catalog_completion(peer: &mut asupersync::net::tcp::VirtualTcpStream, id: i64) {
    let ack = websocket_subscription_test_ack(id, serde_json::json!({"toolsListChanged":true}));
    write_server_text_frame(peer, &ack).await;
    write_server_text_frame(peer, &websocket_subscription_test_terminal(id)).await;
}

#[test]
fn websocket_collector_settles_dropped_catalog_before_reuse() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut client, mut peer) = websocket_subscription_test_client(
            &cx,
            SubscriptionTimeoutPolicy::default(),
            false,
            false,
        )
        .await;
        let owner = client
            .open_owned_subscriptions_listener(
                &cx,
                websocket_catalog_test_filter(),
                FinalRequestMeta::new(ClientCapabilities::default()),
            )
            .await
            .unwrap();
        let busy = client
            .listen_subscriptions_typed(&cx, websocket_catalog_test_filter())
            .await
            .unwrap_err();
        assert_eq!(busy.code, McpErrorCode::InvalidRequest);
        assert_eq!(client.next_id, 3);
        drop(owner);

        // Late ACK and completion belong to the cancelled listen, even though
        // the next collector requests exactly the same filter.
        queue_catalog_completion(&mut peer, 2).await;
        queue_catalog_completion(&mut peer, 3).await;
        let collected = client
            .listen_subscriptions_typed(&cx, websocket_catalog_test_filter())
            .await
            .unwrap();
        assert_eq!(collected.subscription_id, RequestId::Number(3));
        assert_eq!(collected.accepted_filter.tools_list_changed, Some(true));
        assert!(collected.notifications.is_empty());
        assert!(client.retired_requests.is_empty());
        client.close(&cx).await.unwrap();
        let trace = websocket_handle_trace(
            &cx,
            peer,
            &[
                (SERVER_DISCOVER_METHOD, Some(1)),
                ("subscriptions/listen", Some(2)),
                ("notifications/cancelled", None),
                ("subscriptions/listen", Some(3)),
            ],
        )
        .await;
        assert_eq!(trace[2].params.as_ref().unwrap()["requestId"], 2);
    });
}

#[test]
fn websocket_collector_keeps_unread_terminal_until_owner_release() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut client, mut peer) = websocket_subscription_test_client(
            &cx,
            SubscriptionTimeoutPolicy::default(),
            false,
            false,
        )
        .await;
        let mut owner = client
            .open_owned_subscriptions_listener(
                &cx,
                websocket_catalog_test_filter(),
                FinalRequestMeta::new(ClientCapabilities::default()),
            )
            .await
            .unwrap();
        queue_catalog_completion(&mut peer, 2).await;
        let reply = websocket_cache_test_response(3, "tools/list", "sibling", None, "private");
        write_server_text_frame(&mut peer, &reply).await;
        client.list_tools(&cx, None).await.unwrap();
        let busy = client
            .listen_subscriptions_typed(&cx, websocket_catalog_test_filter())
            .await
            .unwrap_err();
        assert_eq!(busy.code, McpErrorCode::InvalidRequest);
        assert_eq!(client.next_id, 4);
        assert!(matches!(
            owner
                .try_next_event(&cx, &McpRequestCancellation::new())
                .unwrap(),
            Some(StdioSubscriptionEvent::Acknowledged(_))
        ));
        drop(owner);
        queue_catalog_completion(&mut peer, 4).await;
        let collected = client
            .listen_subscriptions_typed(&cx, websocket_catalog_test_filter())
            .await
            .unwrap();
        assert_eq!(collected.subscription_id, RequestId::Number(4));
        client.close(&cx).await.unwrap();
        // A terminal was already selected. No cancellation is due.
        websocket_handle_trace(
            &cx,
            peer,
            &[
                (SERVER_DISCOVER_METHOD, Some(1)),
                ("subscriptions/listen", Some(2)),
                ("tools/list", Some(3)),
                ("subscriptions/listen", Some(4)),
            ],
        )
        .await;
    });
}

#[test]
fn websocket_collector_preserves_control_failure_before_allocation() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (io, mut peer) = stalled_cancellation_async_websocket_pair();
        write_server_text_frame(&mut peer, &raw_modern_discovery_source("1")).await;
        let mut client = ClientBuilder::new()
            .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
            .connect_websocket_with_cx(&cx, AsyncWsClientTransport::from_upgraded(io))
            .await
            .unwrap();
        let mut owner = client
            .open_owned_subscriptions_listener(
                &cx,
                websocket_catalog_test_filter(),
                FinalRequestMeta::new(ClientCapabilities::default()),
            )
            .await
            .unwrap();
        let cancelled = McpRequestCancellation::new();
        cancelled.cancel();
        assert!(owner.try_next_event(&cx, &cancelled).unwrap().is_none());
        let error = asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(2),
            client.listen_subscriptions_typed(&cx, websocket_catalog_test_filter()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert_eq!(error.message, "Request timed out");
        assert_eq!(client.next_id, 3);
        assert!(client.closed);
        let saved = owner.try_next_event(&cx, &cancelled).unwrap_err();
        assert_eq!(saved.code, error.code);
        assert_eq!(saved.message, error.message);
        websocket_handle_trace(
            &cx,
            peer,
            &[
                (SERVER_DISCOVER_METHOD, Some(1)),
                ("subscriptions/listen", Some(2)),
            ],
        )
        .await;
    });
}

#[cfg(unix)]
#[test]
fn websocket_collector_routes_late_extension_events_only_to_their_retired_owner() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for late_id in [2, 3] {
            let (io, mut peer) = async_websocket_pair();
            let (id, builder) = websocket_extension_notification_builder();
            let discovery = modern_raw_extension_discovery_response(
                "extension-notification-websocket-peer",
                Some(serde_json::json!({"mode":"raw"})),
            );
            write_server_text_frame(&mut peer, &discovery).await;
            let mut client = builder
                .connect_websocket_with_cx(&cx, AsyncWsClientTransport::from_upgraded(io))
                .await
                .unwrap();
            let first = websocket_extension_event(serde_json::json!(2), "first");
            write_server_text_frame(&mut peer, &serde_json::to_string(&first).unwrap()).await;
            let cancellation = McpRequestCancellation::new();
            let mut callbacks = 0;
            let error = client
                .request_final_extension_with_notifications(
                    &cx,
                    &cancellation,
                    &id,
                    "example/echo",
                    serde_json::json!({"input":"retire-after-event"}),
                    &mut |event| {
                        callbacks += 1;
                        assert_eq!(event.params.unwrap()["value"], "first");
                        cancellation.cancel();
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            assert_eq!(callbacks, 1);
            assert_eq!(client.retired_requests.len(), 1);
            let late = websocket_extension_event(serde_json::json!(late_id), "late");
            write_server_text_frame(&mut peer, &serde_json::to_string(&late).unwrap()).await;
            write_server_text_frame(
                &mut peer,
                r#"{"jsonrpc":"2.0","id":2,"result":{"echoed":"late"}}"#,
            )
            .await;
            queue_catalog_completion(&mut peer, 3).await;
            let collected = client
                .listen_subscriptions_typed(&cx, websocket_catalog_test_filter())
                .await;
            if late_id == 2 {
                let collected = collected.unwrap();
                assert_eq!(collected.subscription_id, RequestId::Number(3));
                assert!(collected.notifications.is_empty());
                assert!(client.retired_requests.is_empty());
                assert!(!client.closed);
                client.close(&cx).await.unwrap();
            } else {
                assert_eq!(collected.unwrap_err().code, McpErrorCode::InvalidRequest);
                assert!(client.closed);
            }
            let trace = websocket_handle_trace(
                &cx,
                peer,
                &[
                    (SERVER_DISCOVER_METHOD, Some(1)),
                    ("example/echo", Some(2)),
                    ("notifications/cancelled", None),
                    ("subscriptions/listen", Some(3)),
                ],
            )
            .await;
            assert_eq!(trace[2].params.as_ref().unwrap()["requestId"], 2);
        }
    });
}

#[cfg(feature = "tasks")]
#[test]
fn websocket_watch_and_collector_replace_only_released_task_owners() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut client, mut handle, mut peer) =
            websocket_handle_client(&cx, websocket_handle_task("working")).await;
        let owner = client
            .open_owned_final_task_subscription_listener(
                &cx,
                owned_task_filter(),
                websocket_explicit_tasks_test_metadata(),
            )
            .await
            .unwrap();
        let live = McpRequestCancellation::new();
        assert!(matches!(
            handle.watch_with_websocket(&cx, &mut client, &live).await,
            Err(error) if error.code == McpErrorCode::InvalidRequest
        ));
        assert_eq!(client.next_id, 4);
        drop(owner);

        // Reuse the connection first through the high-level Task handle,
        // then switch straight from a dropped watch to a catalog collector.
        write_server_text_frame(&mut peer, &websocket_subscription_test_terminal(3)).await;
        let ack =
            websocket_subscription_test_ack(4, serde_json::json!({"taskIds":["handle-task"]}));
        write_server_text_frame(&mut peer, &ack).await;
        let mut watch = handle
            .watch_with_websocket(&cx, &mut client, &live)
            .await
            .unwrap();
        assert!(matches!(
            watch.next_event(&cx, &live).await.unwrap(),
            Some(FinalTaskWatchEvent::Acknowledged { .. })
        ));
        drop(watch);
        write_server_text_frame(&mut peer, &websocket_subscription_test_terminal(4)).await;
        queue_catalog_completion(&mut peer, 5).await;
        let collected = client
            .listen_subscriptions_typed(&cx, websocket_catalog_test_filter())
            .await
            .unwrap();
        assert_eq!(collected.subscription_id, RequestId::Number(5));
        assert!(client.retired_requests.is_empty());
        client.close(&cx).await.unwrap();
        let trace = websocket_handle_trace(
            &cx,
            peer,
            &[
                (SERVER_DISCOVER_METHOD, Some(1)),
                ("tasks/get", Some(2)),
                ("subscriptions/listen", Some(3)),
                ("notifications/cancelled", None),
                ("subscriptions/listen", Some(4)),
                ("notifications/cancelled", None),
                ("subscriptions/listen", Some(5)),
            ],
        )
        .await;
        assert_eq!(trace[3].params.as_ref().unwrap()["requestId"], 3);
        assert_eq!(trace[5].params.as_ref().unwrap()["requestId"], 4);
    });
}
