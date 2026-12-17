//! Caller-owned exact-2024 ingress without an ordinary request in flight.

use super::*;
use std::task::Poll;

async fn subscribed_fixture(
    cx: &Cx,
) -> (
    WebSocketClient<asupersync::net::tcp::VirtualTcpStream>,
    asupersync::net::tcp::VirtualTcpStream,
) {
    let (mut client, mut peer) = websocket_live_log_test_fixture(cx, true).await;
    write_server_text_frame(&mut peer, r#"{"jsonrpc":"2.0","id":2,"result":{}}"#).await;
    client
        .subscribe_resource(cx, "file:///watched")
        .await
        .unwrap();
    (client, peer)
}

async fn next_notification(
    client: &mut WebSocketClient<asupersync::net::tcp::VirtualTcpStream>,
    cx: &Cx,
) -> JsonRpcRequest {
    asupersync::time::timeout(cx.now(), Duration::from_secs(2), async {
        loop {
            if let Some(notification) = client.poll_legacy_notification(cx, None).await.unwrap() {
                return notification;
            }
        }
    })
    .await
    .expect("an idle notification arrives without an application request")
}

#[test]
fn websocket_legacy_idle_poll_delivers_retained_and_idle_updates_without_requests() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut client, mut peer_io) = websocket_live_log_test_fixture(&cx, true).await;
        let notification = r#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///watched"}}"#;
        write_server_text_frame(&mut peer_io, notification).await;
        write_server_text_frame(&mut peer_io, r#"{"jsonrpc":"2.0","id":2,"result":{}}"#).await;
        client
            .subscribe_resource(&cx, "file:///watched")
            .await
            .unwrap();
        assert_eq!(client.legacy_server_notifications.len(), 1);
        assert_eq!(
            next_notification(&mut client, &cx).await.params.unwrap()["uri"],
            "file:///watched"
        );
        assert!(client.take_legacy_notifications().is_empty());

        write_server_text_frame(&mut peer_io, notification).await;
        let update = next_notification(&mut client, &cx).await;
        assert_eq!(update.method, "notifications/resources/updated");
        assert_eq!(client.next_id, 3);
        assert!(!client.has_pending_protocol_work());
        client.close(&cx).await.unwrap();

        let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
        receive_websocket_catalog_test_handshake(&mut peer, &cx, true).await;
        let JsonRpcMessage::Request(subscribe) = peer.recv(&cx).await.unwrap() else {
            panic!("the only ordinary request is the admitted resource subscription");
        };
        assert_eq!(subscribe.method, "resources/subscribe");
        assert_eq!(subscribe.id, Some(RequestId::Number(2)));
        assert_eq!(
            subscribe.params.unwrap(),
            serde_json::json!({"uri": "file:///watched"})
        );
        assert!(matches!(peer.recv(&cx).await, Err(TransportError::Closed)));
    });
}

#[test]
fn websocket_legacy_idle_poll_timeout_and_drop_preserve_partial_frames() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let payload = br#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///watched"}}"#;
        assert!(payload.len() <= 125);
        let mut frame = vec![0x81, u8::try_from(payload.len()).unwrap()];
        frame.extend_from_slice(payload);
        for dropped in [false, true] {
            for split in [1, 2, 17, frame.len() - 1] {
                let (mut client, mut peer_io) = subscribed_fixture(&cx).await;
                peer_io.write_all(&frame[..split]).await.unwrap();
                if dropped {
                    let mut waiting = Box::pin(client.poll_legacy_notification(&cx, None));
                    assert!(
                        std::future::poll_fn(|task_cx| Poll::Ready(waiting.as_mut().poll(task_cx)))
                            .await
                            .is_pending()
                    );
                    drop(waiting);
                } else {
                    assert!(
                        client
                            .poll_legacy_notification(&cx, None)
                            .await
                            .unwrap()
                            .is_none()
                    );
                }
                assert!(client.receiver.is_some());
                assert!(!client.is_closed());
                assert_eq!(client.next_id, 3);
                peer_io.write_all(&frame[split..]).await.unwrap();
                assert_eq!(
                    next_notification(&mut client, &cx).await.params.unwrap()["uri"],
                    "file:///watched"
                );
                client.close(&cx).await.unwrap();
            }
        }
    });
}

#[test]
fn websocket_legacy_idle_poll_cancellation_preserves_subscription_and_sends_no_control() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut client, mut peer_io) = subscribed_fixture(&cx).await;
        let cancellation = McpRequestCancellation::new();
        let mut waiting = Box::pin(client.poll_legacy_notification(&cx, Some(&cancellation)));
        assert!(
            std::future::poll_fn(|task_cx| Poll::Ready(waiting.as_mut().poll(task_cx)))
                .await
                .is_pending()
        );
        cancellation.cancel();
        assert_eq!(
            asupersync::time::timeout(cx.now(), Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap_err()
                .code,
            McpErrorCode::RequestCancelled
        );
        assert!(!client.is_closed());
        assert!(client.retired_requests.is_empty());
        assert_eq!(client.next_id, 3);
        write_server_text_frame(
            &mut peer_io,
            r#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///watched"}}"#,
        )
        .await;
        assert_eq!(
            client
                .poll_legacy_notification(&cx, Some(&cancellation))
                .await
                .unwrap_err()
                .code,
            McpErrorCode::RequestCancelled
        );
        assert_eq!(
            next_notification(&mut client, &cx).await.method,
            "notifications/resources/updated"
        );
        client.close(&cx).await.unwrap();
        let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
        receive_websocket_catalog_test_handshake(&mut peer, &cx, true).await;
        let JsonRpcMessage::Request(subscribe) = peer.recv(&cx).await.unwrap() else {
            panic!("resource subscription reaches the peer");
        };
        assert_eq!(subscribe.method, "resources/subscribe");
        assert!(matches!(peer.recv(&cx).await, Err(TransportError::Closed)));
    });
}

#[test]
fn websocket_legacy_idle_poll_runs_configured_reverse_callbacks() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (client_io, mut peer_io) = async_websocket_pair();
        write_server_text_frame(
            &mut peer_io,
            r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"idle-peer","version":"1"}}}"#,
        )
        .await;
        let callbacks = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&callbacks);
        let handlers = ReverseRequestHandlers::new().with_roots_list(move |callback_cx, _, _| {
            let observed = Arc::clone(&observed);
            Box::pin(async move {
                callback_cx
                    .checkpoint()
                    .map_err(|_| McpError::request_cancelled())?;
                observed.fetch_add(1, Ordering::SeqCst);
                Ok(ListRootsResult::new(Vec::new()))
            })
        });
        let mut client = WebSocketClient::connect_with_reverse_request_handlers_with_cx(
            &cx,
            ClientProtocolPlan::websocket(ProtocolPolicy::LegacyOnly),
            ClientInfo {
                name: "catalog-client".to_owned(),
                version: "7".to_owned(),
            },
            ClientCapabilities::default(),
            handlers,
            AsyncWsClientTransport::from_upgraded(client_io),
        )
        .await
        .unwrap();
        let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
        receive_websocket_catalog_test_handshake(&mut peer, &cx, true).await;
        peer.send(
            &cx,
            &JsonRpcMessage::Request(JsonRpcRequest::new(
                "roots/list",
                Some(serde_json::json!({})),
                RequestId::String("idle-roots".to_owned()),
            )),
        )
        .await
        .unwrap();
        let mut upstream = cx
            .spawn(move |peer_cx| async move {
                let JsonRpcMessage::Response(response) = peer.recv(&peer_cx).await.unwrap() else {
                    panic!("the callback response arrives without an outbound polling request");
                };
                assert_eq!(
                    response.id,
                    Some(RequestId::String("idle-roots".to_owned()))
                );
                assert!(response.error.is_none());
                assert_eq!(response.result.unwrap()["roots"], serde_json::json!([]));
                peer.send(
                    &peer_cx,
                    &JsonRpcMessage::Request(JsonRpcRequest::notification(
                        "notifications/tools/list_changed",
                        None,
                    )),
                )
                .await
                .unwrap();
                assert!(matches!(
                    peer.recv(&peer_cx).await,
                    Err(TransportError::Closed)
                ));
            })
            .unwrap();
        assert_eq!(
            next_notification(&mut client, &cx).await.method,
            "notifications/tools/list_changed"
        );
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        assert_eq!(client.next_id, 2);
        client.close(&cx).await.unwrap();
        upstream.join(&cx).await.unwrap();
    });
}

#[test]
fn websocket_legacy_idle_poll_retires_only_the_abandoned_request_response() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for response_id in [2, 99] {
            let (mut client, mut peer_io) = websocket_live_log_test_fixture(&cx, true).await;
            {
                let mut request = Box::pin(client.request_with_raw_result(&cx, "ping", None));
                assert!(
                    std::future::poll_fn(|task_cx| Poll::Ready(request.as_mut().poll(task_cx)))
                        .await
                        .is_pending()
                );
            }
            write_server_text_frame(
                &mut peer_io,
                &format!(r#"{{"jsonrpc":"2.0","id":{response_id},"result":{{}}}}"#),
            )
            .await;
            write_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#,
            )
            .await;
            if response_id == 2 {
                assert_eq!(
                    next_notification(&mut client, &cx).await.method,
                    "notifications/tools/list_changed"
                );
                assert!(client.retired_requests.is_empty());
                assert!(!client.is_closed());
                client.close(&cx).await.unwrap();
            } else {
                let error = client
                    .poll_legacy_notification(&cx, None)
                    .await
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert!(client.is_closed());
            }
            let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
            receive_websocket_catalog_test_handshake(&mut peer, &cx, true).await;
            let JsonRpcMessage::Request(request) = peer.recv(&cx).await.unwrap() else {
                panic!("the original ping owns request 2");
            };
            assert_eq!(request.method, "ping");
            assert_eq!(request.id, Some(RequestId::Number(2)));
            let JsonRpcMessage::Request(cancel) = peer.recv(&cx).await.unwrap() else {
                panic!("only the abandoned ping is cancelled");
            };
            assert_eq!(cancel.method, "notifications/cancelled");
            assert_eq!(cancel.params.unwrap()["requestId"], 2);
            assert!(matches!(peer.recv(&cx).await, Err(TransportError::Closed)));
        }
    });
}

#[test]
fn websocket_legacy_idle_poll_rejects_wrong_era_and_malformed_notifications() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut modern, _peer) = websocket_catalog_test_fixture(&cx, false).await;
        assert_eq!(
            modern
                .poll_legacy_notification(&cx, None)
                .await
                .unwrap_err()
                .code,
            McpErrorCode::InvalidParams
        );
        assert_eq!(modern.next_id, 2);
        assert!(!modern.is_closed());
        modern.close(&cx).await.unwrap();

        for uri in [serde_json::json!("file:///watched"), serde_json::json!(5)] {
            let (mut client, mut peer_io) = subscribed_fixture(&cx).await;
            write_server_text_frame(
                &mut peer_io,
                &serde_json::json!({
                    "jsonrpc": "2.0", "method": "notifications/resources/updated",
                    "params": {"uri": uri},
                })
                .to_string(),
            )
            .await;
            if uri.is_string() {
                assert_eq!(
                    next_notification(&mut client, &cx).await.params.unwrap()["uri"],
                    uri
                );
                client.close(&cx).await.unwrap();
            } else {
                assert_eq!(
                    client
                        .poll_legacy_notification(&cx, None)
                        .await
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidRequest
                );
                assert!(client.is_closed());
                assert!(client.take_legacy_notifications().is_empty());
            }
        }
    });
}

#[test]
fn websocket_legacy_idle_poll_refuses_an_ambient_timer_for_an_unbacked_caller() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        let (mut client, _peer_io) = subscribed_fixture(&cx).await;
        let unbacked = Cx::for_testing();
        let error = client
            .poll_legacy_notification(&unbacked, None)
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert!(error.message.contains("caller timer driver"));
        assert!(!client.is_closed());
        assert!(
            client
                .poll_legacy_notification(&cx, None)
                .await
                .unwrap()
                .is_none()
        );
        client.close(&cx).await.unwrap();
    });
}

#[test]
fn websocket_legacy_resource_controls_require_admitted_empty_result_acknowledgements() {
    run_test(|| async {
        let cx = Cx::current().unwrap();
        for subscribe in [false, true] {
            for source in ["{}", "[]", "null", r#"{"_meta":[]}"#] {
                let (mut client, mut peer_io) = websocket_live_log_test_fixture(&cx, true).await;
                write_server_text_frame(
                    &mut peer_io,
                    &format!(r#"{{"jsonrpc":"2.0","id":2,"result":{source}}}"#),
                )
                .await;
                let result = if subscribe {
                    client.subscribe_resource(&cx, "file:///watched").await
                } else {
                    client.unsubscribe_resource(&cx, "file:///watched").await
                };
                if source == "{}" {
                    result.expect("an exact legacy empty result commits the resource control");
                } else {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::InvalidRequest);
                }
                assert_eq!(client.next_id, 3);
                assert!(client.transient_request.is_none());
                client.close(&cx).await.unwrap();
            }
        }
    });
}
