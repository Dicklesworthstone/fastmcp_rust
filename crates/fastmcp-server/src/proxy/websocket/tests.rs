//! Native cancellation writes must outlive an individual downstream wait.

#[cfg(feature = "legacy-2024-11-05")]
mod legacy;
#[cfg(feature = "tasks")]
mod tasks;

use std::io;
use std::pin::Pin;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::Duration;

use asupersync::io::ReadBuf;
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
use fastmcp_client::ClientProtocolPlan;
use fastmcp_protocol::protocol_policy::ProtocolPolicy;
use fastmcp_protocol::{ClientInfo, JsonRpcMessage, JsonRpcResponse, RequestId};
use fastmcp_transport::websocket::{AsyncWsClientTransport, AsyncWsServerTransport};
use serde_json::json;

use super::*;
use crate::proxy::{MultiplexedProxyCatalogListener, ProxyClient, finish_proxy_catalog_listener};

#[derive(Default)]
struct ControlGate {
    armed: AtomicBool,
    fail_write: AtomicBool,
    accepted: AtomicUsize,
    parked: AtomicBool,
    released: AtomicBool,
    waker: StdMutex<Option<Waker>>,
}

impl ControlGate {
    fn park(&self, cx: &Context<'_>) {
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        self.parked.store(true, Ordering::Release);
    }

    fn release(&self) {
        self.released.store(true, Ordering::Release);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

/// Accepts one real frame byte before parking the native control write. The
/// gate is armed only after discovery and the listen send have committed.
struct GatedIo {
    inner: VirtualTcpStream,
    gate: Arc<ControlGate>,
}

impl AsyncRead for GatedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.gate.fail_write.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "planted control failure",
            )));
        }
        if this.gate.armed.load(Ordering::Acquire) && !this.gate.released.load(Ordering::Acquire) {
            if this.gate.accepted.load(Ordering::Acquire) != 0 {
                this.gate.park(cx);
                return Poll::Pending;
            }
            let result = Pin::new(&mut this.inner).poll_write(cx, &bytes[..bytes.len().min(1)]);
            if let Poll::Ready(Ok(written)) = result {
                this.gate.accepted.fetch_add(written, Ordering::AcqRel);
            }
            return result;
        }
        Pin::new(&mut this.inner).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.gate.armed.load(Ordering::Acquire)
            && this.gate.accepted.load(Ordering::Acquire) != 0
            && !this.gate.released.load(Ordering::Acquire)
        {
            this.gate.park(cx);
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn run<F, Fut>(scenario: F)
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let parent = Cx::current().unwrap();
        let mut task = parent
            .spawn(move |cx| async move {
                asupersync::time::timeout(cx.now(), Duration::from_secs(5), scenario(cx))
                    .await
                    .expect("owned cleanup completes without a blocking worker");
            })
            .unwrap();
        task.join(&parent).await.unwrap();
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(2)));
}

async fn close_fixture(
    cx: &Cx,
    gate: Arc<ControlGate>,
) -> (
    ProxyWebSocketClient<GatedIo>,
    AsyncWsServerTransport<VirtualTcpStream>,
) {
    let (client_io, peer_io) = VirtualTcpStream::pair(
        "127.0.0.1:45111".parse().unwrap(),
        "127.0.0.1:45112".parse().unwrap(),
    );
    let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
    peer.send(
        cx,
        &JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(1),
            json!({
                "resultType":"complete", "supportedVersions":["2026-07-28"],
                "capabilities":{"tools":{}}, "ttlMs":0, "cacheScope":"private"
            }),
        )),
    )
    .await
    .unwrap();
    let client = WebSocketClient::connect_with_cx(
        cx,
        ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly),
        ClientInfo {
            name: "gateway".to_owned(),
            version: "1".to_owned(),
        },
        ClientCapabilities::default(),
        AsyncWsClientTransport::from_upgraded(GatedIo {
            inner: client_io,
            gate,
        }),
    )
    .await
    .unwrap();
    receive_request(cx, &mut peer, "server/discover", Some(1)).await;
    (ProxyWebSocketClient::new(client).unwrap(), peer)
}

async fn receive_request(
    cx: &Cx,
    peer: &mut AsyncWsServerTransport<VirtualTcpStream>,
    method: &str,
    id: Option<i64>,
) -> fastmcp_protocol::JsonRpcRequest {
    let JsonRpcMessage::Request(request) = peer.recv(cx).await.unwrap() else {
        panic!("expected native request");
    };
    assert_eq!(request.method, method);
    assert_eq!(request.id, id.map(RequestId::Number));
    request
}

async fn pending<F: Future>(mut future: Pin<&mut F>) {
    std::future::poll_fn(|task_cx| {
        assert!(future.as_mut().poll(task_cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[derive(Default)]
struct QueuedWake(AtomicBool);

impl std::task::Wake for QueuedWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[test]
fn websocket_proxy_catalog_events_unlock_a_core_response_waiting_for_downstream_delivery() {
    run(|cx| async move {
        let (backend, mut peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 201);
        let filter = SubscriptionFilter {
            tools_list_changed: Some(true),
            ..SubscriptionFilter::default()
        };
        let mut listener = proxy
            .open_catalog_listener_async(&ctx, filter.clone())
            .await
            .unwrap();
        receive_request(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
        let token = McpRequestCancellation::new();
        let mut active = Box::pin(proxy.try_custom_async_request(
            &ctx,
            "tools/call",
            json!({"name":"wait_for_delivery"}),
        ));
        pending(active.as_mut()).await;
        receive_request(&cx, &mut peer, "tools/call", Some(3)).await;
        for notification in [
            json!({"jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
                "params":{"notifications":filter,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}),
            json!({"jsonrpc":"2.0", "method":"notifications/tools/list_changed",
                "params":{"revision":7,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}),
        ] {
            peer.send(&cx, &serde_json::from_value(notification).unwrap())
                .await
                .unwrap();
        }
        // The ordinary request routes both frames but retains receive/log
        // custody until the peer receives evidence of downstream delivery.
        pending(active.as_mut()).await;
        assert!(backend.client.try_lock_owned().is_err());
        let acknowledged = {
            let mut next = Box::pin(listener.next_async(&cx, &token));
            std::future::poll_fn(|task_cx| {
                assert!(active.as_mut().poll(task_cx).is_pending());
                next.as_mut().poll(task_cx)
            })
            .await
            .unwrap()
        };
        assert!(matches!(
            acknowledged,
            ProxyCatalogListenerEvent::Acknowledged(accepted) if accepted == filter
        ));
        let delivered = {
            let mut next = Box::pin(listener.next_async(&cx, &token));
            std::future::poll_fn(|task_cx| {
                assert!(active.as_mut().poll(task_cx).is_pending());
                next.as_mut().poll(task_cx)
            })
            .await
            .unwrap()
        };
        let ProxyCatalogListenerEvent::Notification(notification) = delivered else {
            panic!("the queued catalog event must reach the downstream listener");
        };
        assert_eq!(notification.method(), "notifications/tools/list_changed");
        assert_eq!(
            notification.encode().unwrap().params.unwrap()["revision"],
            7
        );
        assert!(backend.client.try_lock_owned().is_err());

        // The peer cannot complete the tool before that event is delivered.
        peer.send(
            &cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(3),
                json!({"resultType":"complete","content":[]}),
            )),
        )
        .await
        .unwrap();
        active.await.unwrap().unwrap();
        drop(listener);
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn websocket_proxy_cancelled_catalog_queue_waiter_cannot_deliver_or_steal_replacement_events() {
    run(|cx| async move {
        let (backend, mut peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 202);
        let filter = SubscriptionFilter {
            tools_list_changed: Some(true),
            ..SubscriptionFilter::default()
        };
        let mut listener = proxy
            .open_catalog_listener_async(&ctx, filter.clone())
            .await
            .unwrap();
        receive_request(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
        peer.send(&cx, &serde_json::from_value(json!({
            "jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
            "params":{"notifications":filter,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}
        })).unwrap()).await.unwrap();
        let token = McpRequestCancellation::new();
        assert!(matches!(
            listener.next_async(&cx, &token).await.unwrap(),
            ProxyCatalogListenerEvent::Acknowledged(_)
        ));
        let mut active = Box::pin(proxy.try_custom_async_request(
            &ctx,
            "tools/call",
            json!({"name":"unrelated"}),
        ));
        pending(active.as_mut()).await;
        receive_request(&cx, &mut peer, "tools/call", Some(3)).await;
        let mut waiting = Box::pin(listener.next_async(&cx, &token));
        pending(waiting.as_mut()).await;
        peer.send(
            &cx,
            &serde_json::from_value(json!({
                "jsonrpc":"2.0", "method":"notifications/tools/list_changed",
                "params":{"revision":1,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        pending(active.as_mut()).await;
        token.cancel();
        // Keep the sole ingress owner alive through the selected cancellation
        // write; the unrelated tool remains pending throughout retirement.
        let error = std::future::poll_fn(|task_cx| {
            assert!(active.as_mut().poll(task_cx).is_pending());
            waiting.as_mut().poll(task_cx)
        })
        .await
        .unwrap_err();
        drop(waiting);
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert!(!ctx.request_cancellation().is_cancel_requested());
        assert!(!backend.stop.is_cancel_requested());
        let control = receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
        assert_eq!(control.params.unwrap()["requestId"], 2);
        peer.send(
            &cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(3),
                json!({"resultType":"complete","content":[]}),
            )),
        )
        .await
        .unwrap();
        active.await.unwrap().unwrap();

        // The retired owner remains alive while a new generation uses the
        // same native catalog slot. Its queue cannot become the replacement's.
        let mut replacement = proxy
            .open_catalog_listener_async(&ctx, filter.clone())
            .await
            .unwrap();
        receive_request(&cx, &mut peer, "subscriptions/listen", Some(4)).await;
        for notification in [
            json!({"jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
                "params":{"notifications":filter,"_meta":{"io.modelcontextprotocol/subscriptionId":4}}}),
            json!({"jsonrpc":"2.0", "method":"notifications/tools/list_changed",
                "params":{"revision":2,"_meta":{"io.modelcontextprotocol/subscriptionId":4}}}),
        ] {
            peer.send(&cx, &serde_json::from_value(notification).unwrap())
                .await
                .unwrap();
        }
        let live = McpRequestCancellation::new();
        assert!(matches!(
            listener.next_async(&cx, &live).await,
            Err(_) | Ok(ProxyCatalogListenerEvent::Terminal)
        ));
        assert!(matches!(
            replacement.next_async(&cx, &live).await.unwrap(),
            ProxyCatalogListenerEvent::Acknowledged(_)
        ));
        let ProxyCatalogListenerEvent::Notification(notification) =
            replacement.next_async(&cx, &live).await.unwrap()
        else {
            panic!("replacement owner retains its event");
        };
        assert_eq!(
            notification.encode().unwrap().params.unwrap()["revision"],
            2
        );
        drop(listener);
        drop(replacement);
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn websocket_rechecks_queued_listener_authority() {
    run(|cx| async move {
        let (backend, mut peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let guard = OwnedMutexGuard::lock(backend.client.clone(), &cx)
            .await
            .unwrap();
        let mut listener = crate::proxy::tests::queued_private_listener(
            &cx,
            backend.clone(),
            crate::proxy::ProxyUpstreamAdapter::ModernWebSocket,
            guard,
        )
        .await;
        receive_request(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
        finish_proxy_catalog_listener(listener.as_mut()).await;
        drop(listener);
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn websocket_proxy_queued_listener_waits_for_partial_cancellation_cleanup_and_preserves_failure() {
    run(|cx| async move {
        for (fail_cleanup, cancelled_caller) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let gate = Arc::new(ControlGate::default());
            let (backend, mut peer) = close_fixture(&cx, gate.clone()).await;
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 203);
            let filter = SubscriptionFilter {
                tools_list_changed: Some(true),
                ..SubscriptionFilter::default()
            };
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, filter.clone())
                .await
                .unwrap();
            receive_request(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            peer.send(&cx, &serde_json::from_value(json!({
                "jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
                "params":{"notifications":filter,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}
            })).unwrap()).await.unwrap();
            let token = McpRequestCancellation::new();
            assert!(matches!(
                listener.next_async(&cx, &token).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            let mut active = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"unrelated"}),
            ));
            pending(active.as_mut()).await;
            receive_request(&cx, &mut peer, "tools/call", Some(3)).await;
            gate.armed.store(true, Ordering::Release);
            let wait_cx = if cancelled_caller {
                let cancelled = Cx::for_testing();
                cancelled.set_cancel_requested(true);
                cancelled
            } else {
                cx.clone()
            };
            let mut waiting = Box::pin(listener.next_async(&wait_cx, &token));
            pending(waiting.as_mut()).await;
            if !cancelled_caller {
                token.cancel();
            }
            std::future::poll_fn(|task_cx| {
                assert!(waiting.as_mut().poll(task_cx).is_pending());
                assert!(active.as_mut().poll(task_cx).is_pending());
                if gate.parked.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
            let queued_wake = Arc::new(QueuedWake::default());
            let queue_waker = Waker::from(queued_wake.clone());
            assert!(
                waiting
                    .as_mut()
                    .poll(&mut Context::from_waker(&queue_waker))
                    .is_pending()
            );
            assert!(!queued_wake.0.load(Ordering::Acquire));
            gate.fail_write.store(fail_cleanup, Ordering::Release);
            gate.release();
            let mut active_result = None;
            std::future::poll_fn(|task_cx| {
                if active_result.is_none()
                    && let Poll::Ready(result) = active.as_mut().poll(task_cx)
                {
                    active_result = Some(result);
                }
                if queued_wake.0.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            // The cancelled outer driver has stopped its periodic timer. Its
            // exact queue must wake it when cleanup settles, even though the
            // core still owns the mutex and has received no terminal result.
            let error = waiting.await.unwrap_err();
            assert_eq!(token.is_cancel_requested(), !cancelled_caller);
            assert!(
                ctx.ensure_live().is_ok(),
                "listener retirement cannot cancel the core caller"
            );
            if fail_cleanup {
                assert_ne!(error.code, McpErrorCode::RequestCancelled);
                let active_error = match active_result {
                    Some(result) => result,
                    None => active.await,
                }
                .unwrap_err();
                assert_ne!(active_error.code, McpErrorCode::RequestCancelled);
                assert!(
                    OwnedMutexGuard::lock(backend.client.clone(), &cx)
                        .await
                        .unwrap()
                        .is_closed()
                );
            } else {
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert!(
                    active_result.is_none(),
                    "listener cleanup cannot end the unrelated tool"
                );
                let control =
                    receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
                assert_eq!(control.params.unwrap()["requestId"], 2);
                peer.send(
                    &cx,
                    &JsonRpcMessage::Response(JsonRpcResponse::success(
                        RequestId::Number(3),
                        json!({"resultType":"complete","content":[]}),
                    )),
                )
                .await
                .unwrap();
                active.await.unwrap().unwrap();
            }
            drop(listener);
            let _ = backend.close(&cx).await;
        }
    });
}

#[test]
fn websocket_proxy_revoked_waiters_and_active_calls_preserve_the_connection() {
    run(|cx| async move {
        let (backend, mut peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let proxy = ProxyClient::from_backend(backend.clone());
        let retirement = McpRequestCancellation::new();
        let caller = fastmcp_core::AuthContext::with_subject("owner")
            .with_verification_cancellation(retirement.clone());
        let ctx = McpContext::new(cx.clone(), 106).with_auth(caller);
        let mut active = Box::pin(proxy.call_tool_typed_async(&ctx, "active", json!({})));
        pending(active.as_mut()).await;
        receive_request(&cx, &mut peer, "tools/call", Some(2)).await;
        let mut queued = Box::pin(proxy.call_tool_typed_async(&ctx, "queued", json!({})));
        pending(queued.as_mut()).await;
        assert!(retirement.cancel());
        // Nobody polls the active call yet. The waiter must leave the queue
        // without acquiring the connection or allocating a request ID.
        assert_eq!(
            queued.await.unwrap_err().code,
            McpErrorCode::ResourceForbidden
        );
        assert_eq!(
            active.await.unwrap_err().code,
            McpErrorCode::ResourceForbidden
        );
        assert!(ctx.ensure_live().is_ok());
        assert!(!backend.stop.is_cancel_requested());
        let control = receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
        assert_eq!(control.params.unwrap()["requestId"], 2);

        let live = McpContext::new(cx.clone(), 107);
        let mut next = Box::pin(proxy.call_tool_typed_async(&live, "live", json!({})));
        pending(next.as_mut()).await;
        let request = receive_request(&cx, &mut peer, "tools/call", Some(3)).await;
        assert_eq!(request.params.unwrap()["name"], "live");
        peer.send(
            &cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(3),
                json!({"resultType":"complete","content":[]}),
            )),
        )
        .await
        .unwrap();
        assert_eq!(next.await.unwrap().method(), "tools/call");
        backend.close(&cx).await.unwrap();
        assert!(peer.recv(&cx).await.is_err());
    });
}

#[test]
fn websocket_proxy_listener_rechecks_authority_on_resume() {
    run(|cx| async move {
        for revoke_during_write in [false, true] {
            let gate = Arc::new(ControlGate::default());
            let (backend, mut peer) = close_fixture(&cx, gate.clone()).await;
            let proxy = ProxyClient::from_backend(backend.clone());
            let retirement = McpRequestCancellation::new();
            let caller = fastmcp_core::AuthContext::with_subject("owner")
                .with_verification_cancellation(retirement.clone());
            let ctx = McpContext::new(cx.clone(), 108).with_auth(caller);
            let filter = SubscriptionFilter {
                tools_list_changed: Some(true),
                ..SubscriptionFilter::default()
            };
            gate.armed.store(true, Ordering::Release);
            let mut opening = Box::pin(proxy.open_catalog_listener_async(&ctx, filter.clone()));
            std::future::poll_fn(|task_cx| {
                assert!(opening.as_mut().poll(task_cx).is_pending());
                if gate.parked.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
            if revoke_during_write {
                assert!(retirement.cancel());
            }
            gate.release();
            if revoke_during_write {
                let error = opening.await.err().expect("revoked partial write");
                assert_eq!(error.code, McpErrorCode::ResourceForbidden);
                // The uncertain frame cannot be completed even by close.
                let closed = backend.close(&cx).await;
                assert_eq!(
                    closed.map_err(|error| error.code),
                    backend.close(&cx).await.map_err(|error| error.code)
                );
            } else {
                let mut listener = opening.await.unwrap();
                let listen = receive_request(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
                assert_eq!(listen.params.unwrap()["notifications"], json!(filter));
                let token = McpRequestCancellation::new();
                let mut event = Box::pin(listener.next_async(&cx, &token));
                pending(event.as_mut()).await;
                assert!(retirement.cancel());
                assert_eq!(event.await.unwrap_err().code, McpErrorCode::ResourceForbidden);
                assert!(!token.is_cancel_requested());
                let control =
                    receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
                assert_eq!(control.params.unwrap()["requestId"], 2);
                backend.close(&cx).await.unwrap();
            }
            assert!(ctx.ensure_live().is_ok());
            assert!(peer.recv(&cx).await.is_err());
        }
    });
}

#[test]
fn websocket_proxy_close_retires_silent_core_and_queued_work_without_stopping_other_connections() {
    run(|cx| async move {
        let (mut backend, mut peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let prepared = backend.prepare_native_websocket_request().unwrap().unwrap();
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 101);
        let mut active = Box::pin(proxy.try_custom_async_request(
            &ctx,
            "tools/call",
            json!({"name":"silent","arguments":{}}),
        ));
        pending(active.as_mut()).await;
        receive_request(&cx, &mut peer, "tools/call", Some(2)).await;
        let mut queued = Box::pin(proxy.try_custom_async_request(
            &ctx,
            "tools/call",
            json!({"name":"queued","arguments":{}}),
        ));
        pending(queued.as_mut()).await;
        let (other, mut other_peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let other_proxy = ProxyClient::from_backend(other.clone());
        let mut closing = Box::pin(backend.close(&cx));
        pending(closing.as_mut()).await;
        assert_eq!(
            queued.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        assert!(!ctx.request_cancellation().is_cancel_requested());
        assert!(cx.checkpoint().is_ok());
        drop(closing);
        assert_eq!(
            active.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        let cancelled = receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
        assert_eq!(cancelled.params.unwrap()["requestId"], 2);
        let old_request = CoreRequest::decode(
            ProtocolEra::Modern2026,
            "tools/call",
            Some(&json!({
                "name": "prepared",
                "arguments": {},
                "_meta": FinalRequestMeta::new(ClientCapabilities::default()),
            })),
        )
        .unwrap();
        assert_eq!(
            prepared
                .into_execution()
                .execute(&ctx, old_request, &mut |_| {})
                .await
                .unwrap_err()
                .code,
            McpErrorCode::InvalidRequest
        );
        assert!(backend.prepare_native_websocket_request().is_err());
        assert_eq!(
            proxy
                .try_custom_async_request(&ctx, "tools/call", json!({"name":"new"}))
                .await
                .unwrap_err()
                .code,
            McpErrorCode::InvalidRequest
        );
        other_peer
            .send(
                &cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(
                    RequestId::Number(2),
                    json!({"resultType":"complete","content":[]}),
                )),
            )
            .await
            .unwrap();
        other_proxy
            .try_custom_async_request(&ctx, "tools/call", json!({"name":"independent"}))
            .await
            .unwrap()
            .unwrap();
        receive_request(&cx, &mut other_peer, "tools/call", Some(2)).await;
        backend.close(&cx).await.unwrap();
        backend.close(&cx).await.unwrap();
        assert!(
            peer.recv(&cx).await.is_err(),
            "no queued or new request was sent"
        );
        other.close(&cx).await.unwrap();
    });
}

#[test]
fn websocket_proxy_cancelled_close_wait_retains_partial_cancellation_cleanup_until_retry() {
    run(|cx| async move {
        let gate = Arc::new(ControlGate::default());
        let (backend, mut peer) = close_fixture(&cx, gate.clone()).await;
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 102);
        let mut active =
            Box::pin(proxy.try_custom_async_request(&ctx, "tools/call", json!({"name":"silent"})));
        pending(active.as_mut()).await;
        receive_request(&cx, &mut peer, "tools/call", Some(2)).await;
        gate.armed.store(true, Ordering::Release);
        let mut closing = Box::pin(backend.close(&cx));
        pending(closing.as_mut()).await;
        std::future::poll_fn(|task_cx| {
            assert!(active.as_mut().poll(task_cx).is_pending());
            if gate.parked.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
        pending(closing.as_mut()).await;
        drop(closing);
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert_eq!(
            backend.close(&cancelled).await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        assert_eq!(
            proxy
                .try_custom_async_request(&ctx, "tools/call", json!({"name":"new"}))
                .await
                .unwrap_err()
                .code,
            McpErrorCode::InvalidRequest
        );
        assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
        gate.release();
        assert_eq!(
            active.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        let control = receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
        assert_eq!(control.params.unwrap()["requestId"], 2);
        backend.close(&cx).await.unwrap();
        assert!(peer.recv(&cx).await.is_err());
    });
}

#[test]
fn websocket_proxy_close_stops_catalog_waiters_and_prepared_openings() {
    run(|cx| async move {
        let (mut backend, mut peer) = close_fixture(&cx, Arc::new(ControlGate::default())).await;
        let filter = SubscriptionFilter {
            tools_list_changed: Some(true),
            ..SubscriptionFilter::default()
        };
        let prepared = backend
            .prepare_native_websocket_catalog_listener(filter.clone())
            .unwrap()
            .unwrap();
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 103);
        let mut listener = proxy
            .open_catalog_listener_async(&ctx, filter.clone())
            .await
            .unwrap();
        receive_request(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
        peer.send(&cx, &serde_json::from_value(json!({
            "jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
            "params":{"notifications":filter,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}
        })).unwrap()).await.unwrap();
        let token = McpRequestCancellation::new();
        assert!(matches!(
            listener.next_async(&cx, &token).await.unwrap(),
            ProxyCatalogListenerEvent::Acknowledged(_)
        ));
        let mut waiting = Box::pin(listener.next_async(&cx, &token));
        pending(waiting.as_mut()).await;
        let mut closing = Box::pin(backend.close(&cx));
        pending(closing.as_mut()).await;
        assert_eq!(
            waiting.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        assert!(!token.is_cancel_requested());
        assert!(!ctx.request_cancellation().is_cancel_requested());
        closing.await.unwrap();
        assert!(
            matches!(prepared.open(&ctx).await, Err(error) if error.code == McpErrorCode::InvalidRequest)
        );
        let control = receive_request(&cx, &mut peer, "notifications/cancelled", None).await;
        assert_eq!(control.params.unwrap()["requestId"], 2);
        assert!(peer.recv(&cx).await.is_err());
    });
}

#[test]
fn websocket_proxy_close_retires_a_partial_listener_open_without_flushing_it() {
    run(|cx| async move {
        let gate = Arc::new(ControlGate::default());
        let (backend, mut peer) = close_fixture(&cx, gate.clone()).await;
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 104);
        gate.armed.store(true, Ordering::Release);
        let mut opening = Box::pin(proxy.open_catalog_listener_async(
            &ctx,
            SubscriptionFilter {
                tools_list_changed: Some(true),
                ..SubscriptionFilter::default()
            },
        ));
        std::future::poll_fn(|task_cx| {
            assert!(opening.as_mut().poll(task_cx).is_pending());
            if gate.parked.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
        let mut closing = Box::pin(backend.close(&cx));
        pending(closing.as_mut()).await;
        assert!(
            matches!(opening.await, Err(error) if error.code == McpErrorCode::RequestCancelled)
        );
        let first_close = closing.await;
        let repeated_close = backend.close(&cx).await;
        assert_eq!(
            first_close.map_err(|error| error.code),
            repeated_close.map_err(|error| error.code)
        );
        assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
        assert!(!gate.released.load(Ordering::Acquire));
        assert!(
            OwnedMutexGuard::lock(backend.client.clone(), &cx)
                .await
                .unwrap()
                .is_closed()
        );
        assert!(
            peer.recv(&cx).await.is_err(),
            "an uncertain request frame is never completed"
        );
    });
}

#[cfg(feature = "tasks")]
#[test]
fn websocket_proxy_stop_preserves_only_a_committed_task_creation_receipt() {
    struct StopOnRead {
        inner: VirtualTcpStream,
        stop: Arc<StdMutex<Option<McpRequestCancellation>>>,
    }
    impl AsyncRead for StopOnRead {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let before = buf.filled().len();
            let result = Pin::new(&mut this.inner).poll_read(cx, buf);
            if matches!(&result, Poll::Ready(Ok(())))
                && buf.filled().len() > before
                && let Some(stop) = this.stop.lock().unwrap().take()
            {
                stop.cancel();
            }
            result
        }
    }
    impl AsyncWrite for StopOnRead {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }
    run(|cx| async move {
        let cases = [(false, false), (true, false), (false, true), (true, true)];
        for (task_receipt, revoke) in cases {
            let (io, peer_io) = VirtualTcpStream::pair(
                "127.0.0.1:45121".parse().unwrap(),
                "127.0.0.1:45122".parse().unwrap(),
            );
            let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
            peer.send(&cx, &JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(1), json!({
                "resultType":"complete", "supportedVersions":["2026-07-28"],
                "capabilities":{"tools":{},"extensions":{"io.modelcontextprotocol/tasks":{}}},
                "ttlMs":0, "cacheScope":"private"
            })))).await.unwrap();
            let stop = Arc::new(StdMutex::new(None));
            let native = WebSocketClient::connect_with_cx(
                &cx,
                ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly),
                ClientInfo {
                    name: "gateway".to_owned(),
                    version: "1".to_owned(),
                },
                ClientCapabilities::default(),
                AsyncWsClientTransport::from_upgraded(StopOnRead {
                    inner: io,
                    stop: stop.clone(),
                }),
            )
            .await
            .unwrap();
            let mut backend = ProxyWebSocketClient::new(native).unwrap();
            let retirement = McpRequestCancellation::new();
            let signal = if revoke { &retirement } else { &backend.stop };
            *stop.lock().unwrap() = Some(signal.clone());
            let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let result = if task_receipt {
                json!({"resultType":"task", "taskId":"committed", "status":"working",
                    "createdAt":timestamp, "lastUpdatedAt":timestamp, "ttlMs":600000})
            } else {
                json!({"resultType":"complete","content":[]})
            };
            peer.send(
                &cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(2), result)),
            )
            .await
            .unwrap();
            let prepared = backend
                .prepare_native_websocket_tasks_core_request()
                .unwrap()
                .unwrap();
            let mut ctx = McpContext::new(cx.clone(), 105);
            if revoke {
                let owner = fastmcp_core::AuthContext::with_subject("owner")
                    .with_verification_cancellation(retirement.clone());
                ctx = ctx.with_auth(owner);
            }
            let request = CoreRequest::decode(
                ProtocolEra::Modern2026,
                "tools/call",
                Some(&json!({
                    "name": "work",
                    "_meta": FinalRequestMeta::new(ClientCapabilities::default()),
                })),
            )
            .unwrap();
            let result = prepared
                .into_execution()
                .execute(&ctx, request, &mut |_| {})
                .await;
            if task_receipt {
                assert!(matches!(
                    result,
                    Ok(CoreResult::Final(
                        fastmcp_protocol::FinalCoreResult::ToolsCallTask { .. }
                    ))
                ));
            } else if revoke {
                assert_eq!(result.unwrap_err().code, McpErrorCode::ResourceForbidden);
            } else {
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
            }
            assert_eq!(retirement.is_cancel_requested(), revoke);
            assert_eq!(backend.stop.is_cancel_requested(), !revoke);
            assert!(ctx.ensure_live().is_ok());
            if revoke {
                assert!(backend.prepare_native_websocket_request().unwrap().is_some());
            } else {
                assert!(backend.prepare_native_websocket_request().is_err());
            }
            backend.close(&cx).await.unwrap();
            receive_request(&cx, &mut peer, "server/discover", Some(1)).await;
            receive_request(&cx, &mut peer, "tools/call", Some(2)).await;
            assert!(peer.recv(&cx).await.is_err());
        }
    });
}

#[test]
fn cancelled_proxy_wait_retains_partial_native_control_until_epilogue() {
    run(|cx| async move {
        let (client_io, peer_io) = VirtualTcpStream::pair(
            "127.0.0.1:45101".parse().unwrap(),
            "127.0.0.1:45102".parse().unwrap(),
        );
        let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
        peer.send(
            &cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(1),
                json!({
                    "resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
                    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "peer", "version": "1"}}
                }),
            )),
        )
        .await
        .unwrap();
        let gate = Arc::new(ControlGate::default());
        let mut native = WebSocketClient::connect_with_cx(
            &cx,
            ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly),
            ClientInfo {
                name: "proxy".to_owned(),
                version: "1".to_owned(),
            },
            ClientCapabilities::default(),
            AsyncWsClientTransport::from_upgraded(GatedIo {
                inner: client_io,
                gate: Arc::clone(&gate),
            }),
        )
        .await
        .unwrap();
        let filter = SubscriptionFilter {
            tools_list_changed: Some(true),
            ..SubscriptionFilter::default()
        };
        let owner = native
            .open_owned_subscriptions_listener(
                &cx,
                filter.clone(),
                FinalRequestMeta::new(ClientCapabilities::default()),
            )
            .await
            .unwrap();
        peer.send(
            &cx,
            &serde_json::from_value(json!({
                "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                "params": {"notifications": {"toolsListChanged": true},
                    "_meta": {"io.modelcontextprotocol/subscriptionId": 2}}
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            native
                .next_subscription_event(&cx, &McpRequestCancellation::new())
                .await,
            Ok(StdioSubscriptionEvent::Acknowledged(_))
        ));
        let shared = Arc::new(Mutex::new(native));
        let listener = WebSocketCatalogListener {
            client: Arc::clone(&shared),
            stop: McpRequestCancellation::new(),
            owner,
            context: McpContext::new(cx.clone(), 2),
        };
        let mut mux = MultiplexedProxyCatalogListener::new(vec![Box::new(listener)], filter);
        let outer = McpRequestCancellation::new();
        assert!(matches!(
            mux.next_async(&cx, &outer).await,
            Ok(ProxyCatalogListenerEvent::Acknowledged(_))
        ));
        {
            let mut wait = Box::pin(mux.next_async(&cx, &outer));
            assert!(
                std::future::poll_fn(|task_cx| Poll::Ready(wait.as_mut().poll(task_cx)))
                    .await
                    .is_pending()
            );
        }
        // Elect native cancellation while the outer request is still live.
        // This selects the same control-write ownership as a listener timeout,
        // without relying on a wall-clock race to enter the critical phase.
        gate.armed.store(true, Ordering::Release);
        mux.turns[0].as_ref().unwrap().cancellation.cancel();
        {
            let mut wait = Box::pin(mux.next_async(&cx, &outer));
            std::future::poll_fn(|task_cx| {
                assert!(wait.as_mut().poll(task_cx).is_pending());
                if gate.parked.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(gate.accepted.load(Ordering::Acquire), 1);
            outer.cancel();
            assert!(
                std::future::poll_fn(|task_cx| Poll::Ready(wait.as_mut().poll(task_cx)))
                    .await
                    .is_pending(),
                "ordinary downstream cancellation must retain the partial control write"
            );
        }
        assert!(
            mux.native_cleanup().is_some(),
            "the dropped wait leaves an owned cleanup receipt"
        );
        {
            let mut cleanup = Box::pin(finish_proxy_catalog_listener(&mut mux));
            assert!(
                std::future::poll_fn(|task_cx| Poll::Ready(cleanup.as_mut().poll(task_cx)))
                    .await
                    .is_pending()
            );
        }
        gate.release();
        finish_proxy_catalog_listener(&mut mux).await;
        peer.send(
            &cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(3),
                json!({"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"}),
            )),
        )
        .await
        .unwrap();
        let mut native = OwnedMutexGuard::lock(shared, &cx).await.unwrap();
        native
            .list_tools(&cx, None)
            .await
            .expect("completed cleanup leaves ordinary requests usable");
        assert!(!native.is_closed());
        for method in [
            "server/discover",
            "subscriptions/listen",
            "notifications/cancelled",
            "tools/list",
        ] {
            let JsonRpcMessage::Request(request) = peer.recv(&cx).await.unwrap() else {
                panic!("expected native request");
            };
            assert_eq!(
                request.method, method,
                "one cancellation precedes the ordinary request"
            );
            if method == "notifications/cancelled" {
                assert_eq!(request.params.unwrap()["requestId"], json!(2));
            }
        }
        native.close(&cx).await.unwrap();
    });
}

#[derive(Default)]
struct CustomState {
    token: StdMutex<Option<McpRequestCancellation>>,
    dropped: AtomicBool,
    cancelled_before_drop: AtomicBool,
    cleanup_called: AtomicBool,
}

struct PendingCustom(Arc<CustomState>);

impl ProxyCatalogListener for PendingCustom {
    fn next_async<'a>(
        &'a mut self,
        _cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
    ) -> BoxFuture<'a, McpResult<ProxyCatalogListenerEvent>> {
        *self.0.token.lock().unwrap() = Some(cancellation.clone());
        Box::pin(std::future::pending())
    }

    fn finish_native_cleanup(&mut self) -> BoxFuture<'_, ()> {
        self.0.cleanup_called.store(true, Ordering::Release);
        Box::pin(std::future::pending())
    }
}

impl Drop for PendingCustom {
    fn drop(&mut self) {
        self.0.cancelled_before_drop.store(
            self.0
                .token
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(McpRequestCancellation::is_cancel_requested),
            Ordering::Release,
        );
        self.0.dropped.store(true, Ordering::Release);
    }
}

#[test]
fn arbitrary_catalog_backend_cancellation_stays_prompt_and_signals_owner() {
    run(|cx| async move {
        let state = Arc::new(CustomState::default());
        let mut mux = MultiplexedProxyCatalogListener::new(
            vec![Box::new(PendingCustom(Arc::clone(&state)))],
            SubscriptionFilter::default(),
        );
        let cancellation = McpRequestCancellation::new();
        assert!(matches!(
            mux.next_async(&cx, &cancellation).await,
            Ok(ProxyCatalogListenerEvent::Acknowledged(_))
        ));
        {
            let mut wait = Box::pin(mux.next_async(&cx, &cancellation));
            assert!(
                std::future::poll_fn(|task_cx| Poll::Ready(wait.as_mut().poll(task_cx)))
                    .await
                    .is_pending()
            );
            cancellation.cancel();
            let result =
                std::future::poll_fn(|task_cx| Poll::Ready(wait.as_mut().poll(task_cx))).await;
            assert!(
                matches!(result, Poll::Ready(Err(error)) if error.code == McpErrorCode::RequestCancelled)
            );
        }
        finish_proxy_catalog_listener(&mut mux).await;
        assert!(state.dropped.load(Ordering::Acquire));
        assert!(state.cancelled_before_drop.load(Ordering::Acquire));
        assert!(
            !state.cleanup_called.load(Ordering::Acquire),
            "custom backends cannot opt into the sealed native wait"
        );
    });
}
