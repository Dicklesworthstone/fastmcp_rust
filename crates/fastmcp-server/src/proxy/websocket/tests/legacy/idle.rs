//! Explicit idle proxy receives preserve route and subscriber ownership.

use super::*;

#[derive(Default)]
struct Updates(StdMutex<Vec<String>>);

impl NotificationSender for Updates {
    fn send_progress(&self, _value: f64, _total: Option<f64>, _message: Option<&str>) {}

    fn send_resource_updated(&self, uri: &str) {
        self.0.lock().unwrap().push(uri.to_owned());
    }
}

async fn acknowledge(peer: &mut AsyncWsServerTransport<VirtualTcpStream>, cx: &Cx, id: i64) {
    peer.send(
        cx,
        &JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), json!({}))),
    )
    .await
    .unwrap();
}

async fn update(peer: &mut AsyncWsServerTransport<VirtualTcpStream>, cx: &Cx, uri: &str) {
    peer.send(
        cx,
        &JsonRpcMessage::Request(JsonRpcRequest::notification(
            "notifications/resources/updated",
            Some(json!({"uri": uri})),
        )),
    )
    .await
    .unwrap();
}

async fn assert_control(
    peer: &mut AsyncWsServerTransport<VirtualTcpStream>,
    cx: &Cx,
    method: &str,
    id: i64,
) {
    let JsonRpcMessage::Request(request) = peer.recv(cx).await.unwrap() else {
        panic!("expected an exact legacy resource control");
    };
    assert_eq!(request.method, method);
    assert_eq!(request.id, Some(RequestId::Number(id)));
    assert_eq!(request.params.unwrap(), json!({"uri": "file:///watched"}));
}

async fn wait_for_delivery(proxy: &ProxyClient, ctx: &McpContext) -> usize {
    asupersync::time::timeout(ctx.cx().now(), Duration::from_secs(2), async {
        loop {
            let delivered = proxy.poll_legacy_resource_updates(ctx).await.unwrap();
            if delivered != 0 {
                return delivered;
            }
            asupersync::runtime::yield_now().await;
        }
    })
    .await
    .expect("the caller-owned driver relays an idle resource update")
}

#[test]
fn legacy_proxy_idle_updates_follow_acknowledged_uri_rewrites_and_live_subscribers() {
    run(|cx| async move {
        let (proxy, backend, mut peer) = connect(&cx, ReverseRequestHandlers::new()).await;
        let capture = Arc::new(Updates::default());
        let exposed = "gateway+file:///watched";
        let context = McpContext::new(cx.clone(), 1)
            .with_log_sender(capture.clone())
            .with_resource_subscriptions([exposed]);
        acknowledge(&mut peer, &cx, 2).await;
        proxy
            .change_resource_subscription_async(&context, exposed, "file:///watched", true)
            .await
            .unwrap();
        assert_control(&mut peer, &cx, "resources/subscribe", 2).await;

        update(&mut peer, &cx, "file:///unsubscribed").await;
        assert_eq!(
            proxy.poll_legacy_resource_updates(&context).await.unwrap(),
            0
        );
        assert!(capture.0.lock().unwrap().is_empty());
        update(&mut peer, &cx, "file:///watched").await;
        assert_eq!(wait_for_delivery(&proxy, &context).await, 1);
        assert_eq!(*capture.0.lock().unwrap(), [exposed.to_owned()]);

        acknowledge(&mut peer, &cx, 3).await;
        proxy
            .change_resource_subscription_async(&context, exposed, "file:///watched", false)
            .await
            .unwrap();
        assert_control(&mut peer, &cx, "resources/unsubscribe", 3).await;
        update(&mut peer, &cx, "file:///watched").await;
        assert_eq!(
            proxy.poll_legacy_resource_updates(&context).await.unwrap(),
            0
        );
        assert_eq!(*capture.0.lock().unwrap(), [exposed.to_owned()]);
        backend.close(&cx).await.unwrap();
        assert!(matches!(
            peer.recv(&cx).await,
            Err(fastmcp_transport::TransportError::Closed)
        ));
    });
}

#[test]
fn legacy_proxy_idle_receive_admits_retained_updates_before_relay() {
    run(|cx| async move {
        for modern_metadata in [false, true] {
            let (proxy, backend, mut peer) = connect(&cx, ReverseRequestHandlers::new()).await;
            let capture = Arc::new(Updates::default());
            let context = McpContext::new(cx.clone(), 1)
                .with_log_sender(capture.clone())
                .with_resource_subscriptions(["file:///watched"]);
            let mut parameters = json!({"uri": "file:///watched"});
            if modern_metadata {
                parameters["_meta"] = json!({
                    "io.modelcontextprotocol/subscriptionId": 2,
                });
            }
            peer.send(
                &cx,
                &JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/resources/updated",
                    Some(parameters),
                )),
            )
            .await
            .unwrap();
            acknowledge(&mut peer, &cx, 2).await;
            // A native connection may transfer to a proxy with notifications
            // already queued during an earlier acknowledged subscription.
            {
                let mut client = OwnedMutexGuard::lock(Arc::clone(&backend.client), &cx)
                    .await
                    .unwrap();
                client
                    .subscribe_resource(&cx, "file:///watched")
                    .await
                    .unwrap();
            }
            assert_control(&mut peer, &cx, "resources/subscribe", 2).await;
            let result = proxy.poll_legacy_resource_updates(&context).await;
            if modern_metadata {
                assert_eq!(result.unwrap_err().code, McpErrorCode::InvalidRequest);
                assert!(capture.0.lock().unwrap().is_empty());
            } else {
                assert_eq!(result.unwrap(), 1);
                assert_eq!(*capture.0.lock().unwrap(), ["file:///watched".to_owned()]);
            }
            backend.close(&cx).await.unwrap();
        }
    });
}

#[test]
fn legacy_proxy_idle_receive_releases_route_lock_and_cancellation_preserves_pending_update() {
    run(|cx| async move {
        let (proxy, backend, mut peer) = connect(&cx, ReverseRequestHandlers::new()).await;
        let capture = Arc::new(Updates::default());
        let context = McpContext::new(cx.clone(), 1)
            .with_log_sender(capture.clone())
            .with_resource_subscriptions(["file:///watched"]);
        acknowledge(&mut peer, &cx, 2).await;
        proxy
            .subscribe_resource_async(&context, "file:///watched")
            .await
            .unwrap();
        assert_control(&mut peer, &cx, "resources/subscribe", 2).await;
        update(&mut peer, &cx, "file:///watched").await;

        let connection = OwnedMutexGuard::lock(Arc::clone(&backend.client), &cx)
            .await
            .unwrap();
        let cancelled = McpContext::new(cx.clone(), 2)
            .with_log_sender(capture.clone())
            .with_resource_subscriptions(["file:///watched"]);
        let mut waiting = Box::pin(proxy.poll_legacy_resource_updates(&cancelled));
        assert!(
            std::future::poll_fn(|task_cx| Poll::Ready(waiting.as_mut().poll(task_cx)))
                .await
                .is_pending()
        );
        assert!(
            proxy.inner.try_lock().is_ok(),
            "the route mutex is released before awaiting native ingress"
        );
        cancelled.request_cancellation().cancel();
        assert_eq!(
            waiting.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        assert!(capture.0.lock().unwrap().is_empty());
        drop(connection);

        assert_eq!(wait_for_delivery(&proxy, &context).await, 1);
        assert_eq!(*capture.0.lock().unwrap(), ["file:///watched".to_owned()]);
        backend.close(&cx).await.unwrap();
        assert!(matches!(
            peer.recv(&cx).await,
            Err(fastmcp_transport::TransportError::Closed)
        ));
    });
}
