//! Actual gateway Tasks ownership, continuation, cleanup and native transport.

use super::*;
use std::pin::Pin;
use std::sync::Mutex as StdMutex;
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::runtime::RuntimeBuilder;
use asupersync::sync::OwnedMutexGuard;
use fastmcp_core::{
    AuthContext, ClientCapabilityInfo, ClientImplementationInfo, McpErrorCode, Outcome,
    SessionState,
};
use fastmcp_protocol::{
    ClientCapabilities, ClientInfo, FINAL_LOG_LEVEL_META_KEY, FinalTaskId, JsonRpcMessage,
    JsonRpcRequest, JsonRpcResponse, RequestId, Task, set_task_subscription_ids,
    task_subscription_ids,
};
use fastmcp_transport::memory::{MemoryTransport, create_memory_transport_pair_with_capacity};
use serde_json::{Value, json};

use crate::handler::{FinalToolOutcome, ToolHandler};
use crate::proxy::{
    ProxyBackend, ProxyClient, ProxyFinalTaskRelay, ProxyTaskRetentionPolicy, ProxyToolHandler,
    ProxyUpstreamAdapter, ProxyUpstreamBinding, finish_proxy_task_listener,
};
use fastmcp_protocol::protocol_policy::ProtocolPolicy;

const EXACT_RESULT: &str =
    r#"{"x-first":1.20e+4,"content":[],"x-zero":-0,"x-last":123456789012345678901234567890}"#;

fn run<F: Future<Output = ()>>(test: impl FnOnce(Cx) -> F) {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        assert!(cx.blocking_pool_handle().is_none());
        asupersync::time::timeout(cx.now(), Duration::from_secs(5), test(cx))
            .await
            .expect("native Tasks proxy makes progress on the caller runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

fn discovery(tasks: bool) -> Value {
    let mut capabilities = json!({"tools":{}});
    if tasks {
        capabilities["extensions"] = json!({"io.modelcontextprotocol/tasks":{}});
    }
    json!({"resultType":"complete", "supportedVersions":["2026-07-28"],
        "capabilities":capabilities, "ttlMs":0, "cacheScope":"private"})
}

fn response(id: i64, result: Value) -> JsonRpcMessage {
    JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), result))
}

async fn wire(cx: &Cx, peer: &mut MemoryTransport, source: &str) {
    peer.send_async(cx, &serde_json::from_str(source).unwrap())
        .await
        .unwrap();
}

async fn receive(
    cx: &Cx,
    peer: &mut MemoryTransport,
    method: &str,
    id: Option<i64>,
) -> JsonRpcRequest {
    let JsonRpcMessage::Request(request) = peer.recv_async(cx).await.unwrap() else {
        panic!("upstream request");
    };
    assert_eq!(request.method, method);
    assert_eq!(request.id, id.map(RequestId::Number));
    request
}

async fn connect(cx: &Cx, local_tasks: bool, peer_tasks: bool) -> (MemoryClient, MemoryTransport) {
    let (transport, mut peer) = create_memory_transport_pair_with_capacity(16);
    peer.send_async(cx, &response(1, discovery(peer_tasks)))
        .await
        .unwrap();
    let builder = MemoryClient::builder(ClientInfo {
        name: "configured-gateway".to_owned(),
        version: "1".to_owned(),
    });
    let builder = if local_tasks {
        builder.with_tasks()
    } else {
        builder
    };
    let client = builder.connect(cx, transport).await.unwrap();
    receive(cx, &mut peer, "server/discover", Some(1)).await;
    (client, peer)
}

fn retained_proxy(client: MemoryClient) -> (ProxyClient, ProxyMemoryClient) {
    let native_stdio = client.is_native_stdio();
    let backend = ProxyMemoryClient::new(client).unwrap();
    let proxy = ProxyClient::from_backend_with_upstream_binding(
        backend.clone(),
        ProxyUpstreamBinding {
            era: ProtocolEra::Modern2026,
            adapter: if native_stdio {
                ProxyUpstreamAdapter::ModernAsyncStdio
            } else {
                ProxyUpstreamAdapter::ModernMemory
            },
            policy: ProtocolPolicy::ModernOnly,
            configuration_generation: 71,
        },
        "2026-07-28",
    )
    .unwrap()
    .with_task_retention_policy(
        ProxyTaskRetentionPolicy::new(Duration::from_secs(3600), Duration::from_secs(3600))
            .unwrap(),
    )
    .unwrap();
    (proxy, backend)
}

struct Access;
impl crate::TaskAccessAuthorizer for Access {
    fn authorize(
        &self,
        _ctx: &McpContext,
        _action: crate::TaskAccessAction,
        _original: &crate::FinalTaskOperation,
    ) -> McpResult<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Notifications {
    progress: StdMutex<Vec<String>>,
    logs: StdMutex<Vec<Value>>,
    stop_on_log: Option<McpRequestCancellation>,
    stop_on_progress: Option<McpRequestCancellation>,
}

impl fastmcp_core::NotificationSender for Notifications {
    fn send_progress(&self, _: f64, _: Option<f64>, _: Option<&str>) {
        panic!("final progress must remain exact");
    }
    fn send_progress_exact(
        &self,
        value: serde_json::Number,
        _: Option<serde_json::Number>,
        _: Option<&str>,
    ) {
        self.progress.lock().unwrap().push(value.to_string());
        if let Some(stop) = &self.stop_on_progress {
            stop.cancel();
        }
    }
    fn send_log(&self, _: fastmcp_core::McpLogLevel, _: Option<&str>, data: Value) {
        self.logs.lock().unwrap().push(data);
        if let Some(stop) = &self.stop_on_log {
            stop.cancel();
        }
    }
}

fn relay(proxy: &ProxyClient) -> Arc<ProxyFinalTaskRelay> {
    let relay = proxy
        .final_tasks_relay()
        .unwrap()
        .expect("explicit native Tasks relay");
    relay
        .install_access_authorizers(vec![Arc::new(Access)])
        .unwrap();
    relay
}

fn downstream(cx: &Cx) -> McpContext {
    McpContext::with_state(cx.clone(), 1, SessionState::new())
        .with_client_implementation(ClientImplementationInfo::new("downstream-caller", "2"))
        .with_client_capabilities(ClientCapabilityInfo::new().with_tasks().with_roots(false))
}

fn context(cx: &Cx, owner: &str) -> McpContext {
    downstream(cx).with_auth(AuthContext::with_subject(owner))
}

fn with_notifications(ctx: McpContext, notifications: &Arc<Notifications>) -> McpContext {
    ctx.with_final_request_surface(true)
        .with_min_log_level(Some(fastmcp_core::McpLogLevel::Info))
        .with_log_sender(notifications.clone())
        .with_progress_reporter(fastmcp_core::ProgressReporter::with_marker(
            json!("gateway-progress"),
            notifications.clone(),
        ))
}

fn handler(proxy: &ProxyClient, relay: &Arc<ProxyFinalTaskRelay>) -> ProxyToolHandler {
    ProxyToolHandler::from_final_with_task_relay(
        serde_json::from_value(json!({"name":"work","inputSchema":{"type":"object"}})).unwrap(),
        proxy.clone(),
        Arc::clone(relay),
    )
    .unwrap()
}

fn timestamp() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn task(timestamp: &str, status: &str) -> String {
    let extra = match status {
        "input_required" => r#", "inputRequests":{"roots":{"method":"roots/list"}}"#.to_owned(),
        "completed" => format!(r#", "result":{EXACT_RESULT}"#),
        _ => String::new(),
    };
    format!(
        r#"{{"taskId":"upstream-only","status":"{status}","createdAt":"{timestamp}","lastUpdatedAt":"{timestamp}","ttlMs":600000{extra}}}"#
    )
}

fn task_response(id: i64, kind: &str, task: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"resultType":"{kind}",{} }} }}"#,
        &task[1..task.len() - 1]
    )
}

fn filter(id: FinalTaskId) -> SubscriptionFilter {
    let mut filter = SubscriptionFilter::default();
    set_task_subscription_ids(&mut filter, vec![id]).unwrap();
    filter
}

fn acknowledgement(id: i64, filter: &SubscriptionFilter) -> String {
    json!({"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged", "params":{
        "notifications":filter,"_meta":{"io.modelcontextprotocol/subscriptionId":id}
    }})
    .to_string()
}

fn status_notification(id: i64, task: &str) -> String {
    let params = format!(
        r#"{{"_meta":{{"io.modelcontextprotocol/subscriptionId":{id}}},{}"#,
        &task[1..]
    );
    format!(r#"{{"jsonrpc":"2.0","method":"notifications/tasks","params":{params}}}"#)
}

async fn create_handle(
    handler: &ProxyToolHandler,
    relay: &Arc<ProxyFinalTaskRelay>,
    ctx: &McpContext,
) -> (FinalTaskId, Arc<()>) {
    let Outcome::Ok(FinalToolOutcome::CreateTask {
        work_descriptor, ..
    }) = handler.call_final_outcome_async(ctx, json!({})).await
    else {
        panic!("created upstream Task must reach the gateway registry");
    };
    let registration = Arc::new(());
    let task_id = relay
        .admit_carried_task_for_operation(
            ctx,
            &work_descriptor,
            crate::FinalTaskOperation::for_tool("work", &registration).unwrap(),
        )
        .unwrap()
        .unwrap()
        .task
        .base()
        .task_id
        .clone();
    (task_id, registration)
}

async fn pending<F: Future>(mut future: Pin<&mut F>) {
    std::future::poll_fn(|task| {
        assert!(future.as_mut().poll(task).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[test]
fn native_memory_tasks_gateway_lifecycle_preserves_owner_and_exact_completed_results() {
    run(|cx| async move {
        let (client, mut peer) = connect(&cx, true, true).await;
        let (proxy, backend) = retained_proxy(client);
        let relay = relay(&proxy);
        let notifications = Arc::new(Notifications::default());
        let ctx = with_notifications(context(&cx, "owner"), &notifications);
        let timestamp = timestamp();
        let input = task(&timestamp, "input_required");
        wire(&cx,&mut peer,r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"gateway-progress","progress":1.20e+4}}"#).await;
        wire(&cx, &mut peer, &task_response(2, "task", &input)).await;
        let (handle, _registration) = create_handle(&handler(&proxy, &relay), &relay, &ctx).await;
        assert_ne!(handle.as_str(), "upstream-only");
        assert_eq!(handle.as_str().len(), 43);
        let params =
            json!({"taskId":handle,"_meta":FinalRequestMeta::new(ClientCapabilities::default())});
        let foreign = context(&cx, "other-owner");
        assert!(relay.dispatch_get(&foreign, params.clone()).await.is_err());
        assert!(
            relay
                .dispatch_cancel(&foreign, params.clone())
                .await
                .is_err()
        );
        assert!(
            relay
                .open_listener_async(&foreign, filter(handle.clone()))
                .await
                .is_err()
        );
        let call = receive(&cx, &mut peer, "tools/call", Some(2)).await;
        let log = |from: &str| {
            JsonRpcMessage::Request(JsonRpcRequest::notification(
                "notifications/message",
                Some(json!({"level":"info","data":{"from":from}})),
            ))
        };
        peer.send_async(&cx, &log("earlier")).await.unwrap();
        let mut get = Box::pin(relay.dispatch_get(&ctx, params.clone()));
        let get_request = {
            let mut reading = Box::pin(receive(&cx, &mut peer, "tasks/get", Some(3)));
            std::future::poll_fn(|task| {
                assert!(get.as_mut().poll(task).is_pending());
                reading.as_mut().poll(task)
            })
            .await
        };
        assert!(notifications.logs.lock().unwrap().is_empty());
        peer.send_async(&cx, &log("get")).await.unwrap();
        pending(get.as_mut()).await;
        assert_eq!(*notifications.logs.lock().unwrap(), [json!({"from":"get"})]);
        wire(&cx, &mut peer, &task_response(3, "complete", &input)).await;
        assert_eq!(get.await.unwrap().task.base().task_id, handle);
        let update = json!({"taskId":handle,"inputResponses":{"roots":{"roots":[]}},"_meta":FinalRequestMeta::new(ClientCapabilities::default())});
        assert!(
            relay
                .dispatch_update(&foreign, update.clone())
                .await
                .is_err()
        );
        peer.send_async(&cx, &response(4, json!({"resultType":"complete"})))
            .await
            .unwrap();
        relay.dispatch_update(&ctx, update).await.unwrap();
        peer.send_async(&cx, &response(5, json!({"resultType":"complete"})))
            .await
            .unwrap();
        relay.dispatch_cancel(&ctx, params).await.unwrap();

        let upstream_filter = filter(FinalTaskId::parse("upstream-only").unwrap());
        wire(&cx, &mut peer, &acknowledgement(6, &upstream_filter)).await;
        let mut listener = relay
            .open_listener_async(&ctx, filter(handle.clone()))
            .await
            .unwrap();
        let cancellation = McpRequestCancellation::new();
        let ProxyFinalTaskListenerEvent::Acknowledged(accepted) =
            listener.next_async(&cx, &cancellation).await.unwrap()
        else {
            panic!("acknowledgement");
        };
        assert_eq!(
            task_subscription_ids(&accepted).unwrap().unwrap(),
            vec![handle.clone()]
        );
        let completed = task(&timestamp, "completed");
        wire(&cx,&mut peer,r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"gateway-progress","progress":13000}}"#).await;
        wire(&cx,&mut peer,r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":{"from":"subscription"}}}"#).await;
        wire(&cx, &mut peer, &status_notification(6, &completed)).await;
        // A changed status is revalidated through a fresh authorized get.
        wire(&cx, &mut peer, &task_response(7, "complete", &completed)).await;
        let ProxyFinalTaskListenerEvent::Notification(notification) =
            listener.next_async(&cx, &cancellation).await.unwrap()
        else {
            panic!("Task notification");
        };
        assert_eq!(notification.params.task.base().task_id, handle);
        let Task::Completed { result, .. } = notification.params.task else {
            panic!("completed Task");
        };
        // MemoryTransport accepts only typed JsonRpcMessage values (no raw wire
        // ingress) and serde_json forbids preserve_order; map keys are canonical
        // while every numeric lexeme and opaque member survives verbatim.
        assert_eq!(
            serde_json::to_string(&result).unwrap(),
            serde_json::to_string(&serde_json::from_str::<Value>(EXACT_RESULT).unwrap()).unwrap(),
        );
        peer.send_async(&cx, &response(6, json!({"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":6}}))).await.unwrap();
        assert!(matches!(
            listener.next_async(&cx, &cancellation).await.unwrap(),
            ProxyFinalTaskListenerEvent::Terminal
        ));
        finish_proxy_task_listener(listener.as_mut()).await;
        peer.send_async(
            &cx,
            &response(
                8,
                json!({"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}),
            ),
        )
        .await
        .unwrap();
        proxy.catalog_typed_with_cx(&cx).await.unwrap();
        // Reuse the two requests consumed to establish the log boundary.
        let mut published = [call, get_request].into_iter();
        for (method, id) in [
            ("tools/call", 2),
            ("tasks/get", 3),
            ("tasks/update", 4),
            ("tasks/cancel", 5),
            ("subscriptions/listen", 6),
            ("tasks/get", 7),
            ("tools/list", 8),
        ] {
            let request = match published.next() {
                Some(request) => request,
                None => receive(&cx, &mut peer, method, Some(id)).await,
            };
            let sent = request.params.unwrap();
            if (2..=7).contains(&id) {
                assert_eq!(
                    sent["_meta"][fastmcp_protocol::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"],
                    json!({"io.modelcontextprotocol/tasks":{}})
                );
                assert_eq!(
                    sent["_meta"][fastmcp_protocol::FINAL_CLIENT_INFO_META_KEY]["name"],
                    "downstream-caller"
                );
            }
            if matches!(method, "tasks/get" | "tasks/update" | "tasks/cancel") {
                assert_eq!(sent["taskId"], "upstream-only");
            }
            if id == 8 {
                assert!(
                    sent["_meta"][fastmcp_protocol::FINAL_CLIENT_CAPABILITIES_META_KEY]
                        .get("extensions")
                        .is_none()
                );
            }
            if id == 6 {
                assert!(sent["_meta"].get("progressToken").is_none());
                assert!(sent["_meta"].get(FINAL_LOG_LEVEL_META_KEY).is_none());
            }
        }
        assert_eq!(
            *notifications.progress.lock().unwrap(),
            vec!["1.20e+4".to_owned()]
        );
        assert_eq!(
            *notifications.logs.lock().unwrap(),
            vec![json!({"from":"get"})]
        );
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn native_memory_tasks_gateway_listener_cancellation_flushes_once_and_preserves_siblings() {
    run(|cx| async move {
        let (client, mut peer) = connect(&cx, true, true).await;
        let (proxy, backend) = retained_proxy(client);
        let relay = relay(&proxy);
        let ctx = context(&cx, "owner");
        let snapshot = task(&timestamp(), "working");
        wire(&cx, &mut peer, &task_response(2, "task", &snapshot)).await;
        let (handle, _registration) = create_handle(&handler(&proxy, &relay), &relay, &ctx).await;
        receive(&cx, &mut peer, "tools/call", Some(2)).await;
        let upstream_filter = filter(FinalTaskId::parse("upstream-only").unwrap());
        wire(&cx, &mut peer, &acknowledgement(3, &upstream_filter)).await;
        let mut listener = relay
            .open_listener_async(&ctx, filter(handle.clone()))
            .await
            .unwrap();
        let cancellation = McpRequestCancellation::new();
        assert!(matches!(
            listener.next_async(&cx, &cancellation).await.unwrap(),
            ProxyFinalTaskListenerEvent::Acknowledged(_)
        ));
        receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;
        wire(&cx, &mut peer, &acknowledgement(4, &upstream_filter)).await;
        let mut sibling = relay
            .open_listener_async(&ctx, filter(handle.clone()))
            .await
            .unwrap();
        let sibling_cancellation = McpRequestCancellation::new();
        assert!(matches!(
            sibling
                .next_async(&cx, &sibling_cancellation)
                .await
                .unwrap(),
            ProxyFinalTaskListenerEvent::Acknowledged(_)
        ));
        receive(&cx, &mut peer, "subscriptions/listen", Some(4)).await;
        let mut waiting = Box::pin(listener.next_async(&cx, &cancellation));
        pending(waiting.as_mut()).await;
        cancellation.cancel();
        assert_eq!(
            waiting.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        finish_proxy_task_listener(listener.as_mut()).await;
        finish_proxy_task_listener(listener.as_mut()).await;
        let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
        assert_eq!(cancelled.params.unwrap()["requestId"], 3);
        wire(&cx, &mut peer, &task_response(5, "complete", &snapshot)).await;
        relay.dispatch_get(&ctx, json!({"taskId":handle,"_meta":FinalRequestMeta::new(ClientCapabilities::default())})).await.unwrap();
        receive(&cx, &mut peer, "tasks/get", Some(5)).await;
        peer.send_async(&cx, &response(4, json!({"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":4}}))).await.unwrap();
        assert!(matches!(
            sibling
                .next_async(&cx, &sibling_cancellation)
                .await
                .unwrap(),
            ProxyFinalTaskListenerEvent::Terminal
        ));
        finish_proxy_task_listener(sibling.as_mut()).await;
        assert!(!sibling_cancellation.is_cancel_requested());
        assert!(ctx.ensure_live().is_ok());
        assert!(
            !OwnedMutexGuard::lock(backend.client.clone(), &cx)
                .await
                .unwrap()
                .is_closed()
        );
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn native_memory_tasks_gateway_mrtr_resume_can_create_a_task_without_erasing_inputs() {
    use crate::bidirectional::{
        MrtrExchangeBinding, MrtrExchangeRegistry, MrtrInputRequest, MrtrInputRequests, MrtrRetry,
    };
    run(|cx| async move {
        let (client, mut peer) = connect(&cx, true, true).await;
        let (proxy, backend) = retained_proxy(client);
        let relay = relay(&proxy);
        let ctx = context(&cx, "owner");
        let handler = handler(&proxy, &relay);
        peer.send_async(&cx, &response(2, json!({"resultType":"input_required","requestState":"private-state","inputRequests":{"roots":{"method":"roots/list"}}}))).await.unwrap();
        let Outcome::Ok(FinalToolOutcome::InputRequired(required)) = handler
            .call_final_outcome_async(&ctx, json!({"value":73}))
            .await
        else {
            panic!("MRTR branch");
        };
        let registry = MrtrExchangeRegistry::new();
        let binding = MrtrExchangeBinding::new(
            "tools/call",
            "work".to_owned(),
            [7; 32],
            [9; 32],
            None,
            [11; 32],
        );
        let issued = registry
            .issue_bound(
                ctx.request_cancellation(),
                binding.clone(),
                MrtrInputRequests::new([("roots".to_owned(), MrtrInputRequest::roots())]).unwrap(),
                required.request_state().map(str::to_owned),
            )
            .unwrap();
        let encoded = serde_json::to_value(issued).unwrap();
        let downstream_state = encoded["requestState"].as_str().unwrap();
        assert_ne!(downstream_state, "private-state");
        assert!(
            registry
                .accept_wire_bound(
                    downstream_state,
                    &binding,
                    &std::collections::BTreeMap::from([(
                        "roots".to_owned(),
                        json!({"action":"decline"})
                    )])
                )
                .is_err()
        );
        let MrtrRetry::Complete(resume) = registry
            .accept_wire_bound(
                downstream_state,
                &binding,
                &std::collections::BTreeMap::from([("roots".to_owned(), json!({"roots":[]}))]),
            )
            .unwrap()
        else {
            panic!("bound continuation");
        };
        wire(
            &cx,
            &mut peer,
            &task_response(3, "task", &task(&timestamp(), "working")),
        )
        .await;
        let Outcome::Ok(FinalToolOutcome::CreateTask {
            work_descriptor, ..
        }) = handler
            .call_final_outcome_async_resuming_in_request(
                &ctx,
                &cx,
                json!({"value":73}),
                Some(&resume),
            )
            .await
        else {
            panic!("resumed Task receipt");
        };
        let registration = Arc::new(());
        let created = relay
            .admit_carried_task_for_operation(
                &ctx,
                &work_descriptor,
                crate::FinalTaskOperation::for_tool("work", &registration).unwrap(),
            )
            .unwrap()
            .unwrap();
        assert_ne!(created.task.base().task_id.as_str(), "upstream-only");
        receive(&cx, &mut peer, "tools/call", Some(2)).await;
        let resumed = receive(&cx, &mut peer, "tools/call", Some(3))
            .await
            .params
            .unwrap();
        assert_eq!(resumed["requestState"], "private-state");
        assert_eq!(resumed["inputResponses"], json!({"roots":{"roots":[]}}));
        assert_eq!(resumed["arguments"], json!({"value":73}));
        assert_eq!(
            resumed["_meta"][fastmcp_protocol::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"],
            json!({"io.modelcontextprotocol/tasks":{}})
        );
        assert_eq!(
            proxy.final_task_registry_snapshot_for_test().unwrap()["pendingCreations"],
            0
        );
        backend.close(&cx).await.unwrap();
    });
}

#[test]
fn native_memory_tasks_require_local_opt_in_and_positive_retention() {
    run(|cx| async move {
        for local in [false, true] {
            let (client, mut peer) = connect(&cx, local, true).await;
            let proxy = ProxyClient::from_memory(client, 0).unwrap();
            if local {
                assert!(proxy.final_tasks_relay().is_err());
            } else {
                assert!(proxy.final_tasks_relay().unwrap().is_none());
            }
            let proxy = proxy
                .with_task_retention_policy(
                    ProxyTaskRetentionPolicy::new(
                        Duration::from_secs(3600),
                        Duration::from_secs(3600),
                    )
                    .unwrap(),
                )
                .unwrap();
            assert_eq!(proxy.final_tasks_relay().unwrap().is_some(), local);
            peer.send_async(
                &cx,
                &response(
                    2,
                    json!({"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}),
                ),
            )
            .await
            .unwrap();
            proxy.catalog_typed_with_cx(&cx).await.unwrap();
            let sent = receive(&cx, &mut peer, "tools/list", Some(2))
                .await
                .params
                .unwrap();
            assert!(
                sent["_meta"][fastmcp_protocol::FINAL_CLIENT_CAPABILITIES_META_KEY]
                    .get("extensions")
                    .is_none()
            );
        }
    });
}

#[test]
fn native_memory_tasks_silent_listener_yields_receive_custody_to_control_requests() {
    run(|cx| async move {
        let (client, mut peer) = connect(&cx, true, true).await;
        let (proxy, backend) = retained_proxy(client);
        let ctx = context(&cx, "owner");
        let task_id = FinalTaskId::parse("upstream-only").unwrap();
        let upstream_filter = filter(task_id.clone());
        wire(&cx, &mut peer, &acknowledgement(2, &upstream_filter)).await;
        let mut listener = proxy
            .open_final_task_listener_async(&ctx, upstream_filter)
            .await
            .unwrap();
        let cancellation = McpRequestCancellation::new();
        assert!(matches!(
            listener.next_async(&cx, &cancellation).await.unwrap(),
            ProxyFinalTaskListenerEvent::Acknowledged(_)
        ));
        receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
        let mut waiting = Box::pin(listener.next_async(&cx, &cancellation));
        pending(waiting.as_mut()).await;
        let mut get = Box::pin(proxy.get_final_task(&ctx, task_id));
        let sent = {
            let mut receive = Box::pin(peer.recv_async(&cx));
            std::future::poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending());
                assert!(get.as_mut().poll(task).is_pending());
                receive.as_mut().poll(task)
            })
            .await
            .unwrap()
        };
        let JsonRpcMessage::Request(sent) = sent else {
            panic!("control request");
        };
        assert_eq!(sent.method, "tasks/get");
        assert_eq!(sent.id, Some(RequestId::Number(3)));
        wire(
            &cx,
            &mut peer,
            &task_response(3, "complete", &task(&timestamp(), "working")),
        )
        .await;
        let result = std::future::poll_fn(|task| {
            assert!(waiting.as_mut().poll(task).is_pending());
            get.as_mut().poll(task)
        })
        .await
        .unwrap();
        assert_eq!(result.task.base().task_id.as_str(), "upstream-only");
        cancellation.cancel();
        assert_eq!(
            waiting.await.unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        finish_proxy_task_listener(listener.as_mut()).await;
        assert_eq!(
            receive(&cx, &mut peer, "notifications/cancelled", None)
                .await
                .params
                .unwrap()["requestId"],
            2
        );
        backend.close(&cx).await.unwrap();
    });
}

// A reply becomes readable only after the corresponding request line.
// A pre-publication read must neither cancel the caller nor consume a reply.
#[derive(Default)]
struct NativeOutput {
    bytes: Vec<u8>,
    requests: usize,
    reader: Option<std::task::Waker>,
    hold_call_flush: bool,
    flush_waiter: Option<std::task::Waker>,
}

struct NativeReader {
    output: Arc<StdMutex<NativeOutput>>,
    frames: std::collections::VecDeque<Vec<u8>>,
    offset: usize,
    delivered: usize,
    cancellation: Option<McpRequestCancellation>,
}

impl AsyncRead for NativeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(frame) = self.frames.front() else {
            return Poll::Ready(Ok(()));
        };
        {
            let mut output = self.output.lock().unwrap();
            if self.delivered >= output.requests {
                output.reader = Some(task.waker().clone());
                // The codec has consumed every line in the call's reply batch
                // once it asks for more input. Only now release the held flush.
                if let Some(writer) = output.flush_waiter.take() {
                    output.hold_call_flush = false;
                    drop(output);
                    writer.wake();
                }
                return Poll::Pending;
            }
        }
        let size = frame.len();
        let count = buffer.remaining().min(size - self.offset);
        buffer.put_slice(&frame[self.offset..self.offset + count]);
        self.offset += count;
        if self.offset == size {
            self.frames.pop_front();
            self.offset = 0;
            self.delivered += 1;
            if self.delivered == 2
                && let Some(cancellation) = self.cancellation.take()
            {
                cancellation.cancel();
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct NativeWriter(Arc<StdMutex<NativeOutput>>);
impl AsyncWrite for NativeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut output = self.0.lock().unwrap();
        output.bytes.extend_from_slice(bytes);
        if bytes.ends_with(b"\n") {
            output.requests += 1;
            let reader = output.reader.take();
            drop(output);
            if let Some(reader) = reader {
                reader.wake();
            }
        }
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut output = self.0.lock().unwrap();
        if output.hold_call_flush && output.requests == 2 {
            output.flush_waiter = Some(task.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn native_task_client(
    cx: &Cx,
    output: &Arc<StdMutex<NativeOutput>>,
    replies: impl IntoIterator<Item = String>,
    cancellation: Option<McpRequestCancellation>,
) -> MemoryClient {
    let discovery = serde_json::to_string(&response(1, discovery(true))).unwrap();
    let frames = std::iter::once(discovery)
        .chain(replies)
        .map(|frame| format!("{frame}\n").into_bytes())
        .collect();
    MemoryClient::builder(ClientInfo {
        name: "native-gateway".to_owned(),
        version: "1".to_owned(),
    })
    .with_tasks()
    .connect_stdio_io(
        cx,
        NativeReader {
            output: Arc::clone(output),
            frames,
            offset: 0,
            delivered: 0,
            cancellation,
        },
        NativeWriter(Arc::clone(output)),
    )
    .await
    .unwrap()
}

#[test]
fn native_async_stdio_tasks_receipt_survives_cancellation_and_connection_remains_usable() {
    run(|cx| async move {
        let timestamp = timestamp();
        let cancellation = McpRequestCancellation::new();
        let output = Arc::new(StdMutex::new(NativeOutput::default()));
        let client = native_task_client(
            &cx,
            &output,
            [
                task_response(2, "task", &task(&timestamp, "working")),
                task_response(3, "complete", &task(&timestamp, "completed")),
            ],
            Some(cancellation.clone()),
        )
        .await;
        let (proxy, backend) = retained_proxy(client);
        assert_eq!(
            proxy.upstream_binding().unwrap().adapter(),
            ProxyUpstreamAdapter::ModernAsyncStdio
        );
        let ctx = context(&cx, "owner").with_request_cancellation(cancellation.clone());
        let FinalToolCallOutcome::Task(created) = proxy
            .call_tool_final_outcome(&ctx, "work", json!({}))
            .await
            .unwrap()
        else {
            panic!("received Task commitment must survive cancellation");
        };
        assert!(cancellation.is_cancel_requested());
        assert_eq!(created.task.base().task_id.as_str(), "upstream-only");
        let result = proxy
            .get_final_task(&context(&cx, "owner"), created.task.base().task_id.clone())
            .await
            .unwrap();
        let Task::Completed { result, .. } = result.task else {
            panic!("completed native Task");
        };
        assert_eq!(serde_json::to_string(&result).unwrap(), EXACT_RESULT);
        backend.close(&cx).await.unwrap();
        let wire = String::from_utf8(output.lock().unwrap().bytes.clone()).unwrap();
        let methods: Vec<String> = wire
            .lines()
            .map(|line| serde_json::from_str::<JsonRpcRequest>(line).unwrap().method)
            .collect();
        assert_eq!(methods, ["server/discover", "tools/call", "tasks/get"]);
    });
}

fn assert_native_request(output: &StdMutex<NativeOutput>, method: &str, next: Option<&str>) {
    let output = output.lock().unwrap();
    assert!(!output.hold_call_flush);
    let requests: Vec<JsonRpcRequest> = std::str::from_utf8(&output.bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let methods: Vec<_> = requests.iter().map(|r| r.method.as_str()).collect();
    let mut expected = vec!["server/discover", method];
    expected.extend(next);
    assert_eq!(methods, expected);
    assert_eq!(requests[1].id, Some(RequestId::Number(2)));
    for request in &requests[1..] {
        let params = request.params.as_ref().unwrap();
        if request.method == "tasks/get" {
            assert_eq!(params["taskId"], "upstream-only");
        } else if request.method == "notifications/cancelled" {
            assert!(request.id.is_none());
            assert_eq!(params["requestId"], 2);
        }
    }
}

#[test]
fn native_async_stdio_log_error_preserves_only_an_elected_task_receipt() {
    run(|cx| async move {
        let timestamp = timestamp();
        let receipt = task_response(2, "task", &task(&timestamp, "working"));
        let malformed = task_response(2, "task", &task(&timestamp, "invalid"));
        let ordinary = response(2, json!({"resultType":"complete","content":[]}));
        let complete = serde_json::to_string(&ordinary).unwrap();
        let progress = concat!(
            r#"{"jsonrpc":"2.0","method":"notifications/progress","#,
            r#""params":{"progressToken":"gateway-progress","progress":1.20e+4}}"#,
            "\n",
        );
        // With an immediate flush, the same receipt is still unread when the
        // malformed log stops the call. Only the pending call needs a cancel.
        let cancel = Some("notifications/cancelled");
        for (level, hold_call_flush, queued, reply, last_method) in [
            ("info", true, progress, &receipt, Some("tasks/get")),
            ("invalid", true, progress, &receipt, Some("tasks/get")),
            ("invalid", true, "", &receipt, Some("tasks/get")),
            ("invalid", true, progress, &complete, None),
            ("invalid", true, progress, &malformed, None),
            ("invalid", false, progress, &receipt, cancel),
        ] {
            let log = |level: &str, data: &str| {
                json!({"jsonrpc":"2.0","method":"notifications/message",
                    "params":{"level":level,"data":data}})
            };
            let batch = format!(
                "{}\n{}\n{}\n{queued}{reply}",
                log("info", "first"),
                log(level, "middle"),
                log("info", "last"),
            );
            let output = Arc::new(StdMutex::new(NativeOutput {
                hold_call_flush,
                ..NativeOutput::default()
            }));
            let get = task_response(3, "complete", &task(&timestamp, "completed"));
            let client = native_task_client(&cx, &output, [batch, get], None).await;
            let (proxy, backend) = retained_proxy(client);
            let relay = relay(&proxy);
            let handler = handler(&proxy, &relay);
            let notifications = Arc::new(Notifications::default());
            let ctx = with_notifications(context(&cx, "owner"), &notifications);
            if last_method == Some("tasks/get") {
                let (handle, _registration) = create_handle(&handler, &relay, &ctx).await;
                assert_ne!(handle.as_str(), "upstream-only");
                let params = json!({"taskId":handle,
                    "_meta":FinalRequestMeta::new(ClientCapabilities::default())});
                let foreign = context(&cx, "other-owner");
                assert!(relay.dispatch_get(&foreign, params.clone()).await.is_err());
                let completed = relay.dispatch_get(&ctx, params).await.unwrap().task;
                assert_eq!(completed.base().task_id, handle);
                let Task::Completed { result, .. } = completed else {
                    panic!("expected the committed Task's completed result");
                };
                assert_eq!(serde_json::to_string(&result).unwrap(), EXACT_RESULT);
            } else {
                let Outcome::Err(error) = handler.call_final_outcome_async(&ctx, json!({})).await
                else {
                    panic!("malformed log must fail a call without an elected Task");
                };
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert_eq!(
                    error.message,
                    "Proxy memory upstream returned an invalid log notification"
                );
            }
            if level == "info" {
                assert_eq!(
                    *notifications.logs.lock().unwrap(),
                    ["first", "middle", "last"]
                );
                assert_eq!(*notifications.progress.lock().unwrap(), ["1.20e+4"]);
            } else {
                assert_eq!(*notifications.logs.lock().unwrap(), ["first"]);
                assert!(notifications.progress.lock().unwrap().is_empty());
            }
            backend.close(&cx).await.unwrap();
            assert_native_request(&output, "tools/call", last_method);
        }
    });
}

#[test]
fn native_async_stdio_revoked_callback_only_preserves_committed_task_receipts() {
    run(|cx| async move {
        let timestamp = timestamp();
        let log = json!({"jsonrpc":"2.0","method":"notifications/message",
            "params":{"level":"info","data":"start"}});
        let progress = json!({"jsonrpc":"2.0","method":"notifications/progress",
            "params":{"progressToken":"gateway-progress","progress":1}});
        for hold_call_flush in [false, true] {
            for read in [false, true] {
                let output = Arc::new(StdMutex::new(NativeOutput {
                    hold_call_flush,
                    ..NativeOutput::default()
                }));
                let reply = if read {
                    task_response(2, "complete", &task(&timestamp, "completed"))
                } else {
                    task_response(2, "task", &task(&timestamp, "working"))
                };
                let batch = format!("{log}\n{progress}\n{reply}");
                let next = task_response(3, "complete", &task(&timestamp, "completed"));
                let client = native_task_client(&cx, &output, [batch, next], None).await;
                let (proxy, backend) = retained_proxy(client);
                let retired = McpRequestCancellation::new();
                let notifications = Arc::new(Notifications {
                    stop_on_log: Some(retired.clone()),
                    ..Notifications::default()
                });
                let owner = AuthContext::with_subject("owner")
                    .with_verification_cancellation(retired.clone());
                let ctx = with_notifications(downstream(&cx).with_auth(owner), &notifications);
                let id = FinalTaskId::parse("upstream-only").unwrap();
                if read {
                    let error = proxy.get_final_task(&ctx, id).await.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::ResourceForbidden);
                } else {
                    let result = proxy.call_tool_final_outcome(&ctx, "work", json!({})).await;
                    if hold_call_flush {
                        assert!(matches!(
                            result.unwrap(),
                            FinalToolCallOutcome::Task(created) if created.task.base().task_id == id
                        ));
                    } else {
                        assert_eq!(result.unwrap_err().code, McpErrorCode::ResourceForbidden);
                    }
                }
                assert!(retired.is_cancel_requested());
                assert!(ctx.ensure_live().is_ok());
                assert_eq!(*notifications.logs.lock().unwrap(), ["start"]);
                assert!(notifications.progress.lock().unwrap().is_empty());
                let cancel = (!hold_call_flush).then_some("notifications/cancelled");
                let method = if read { "tasks/get" } else { "tools/call" };
                assert_native_request(&output, method, cancel);
                backend.close(&cx).await.unwrap();
            }
        }
    });
}

#[test]
fn native_async_stdio_callback_stop_precedes_unread_task_receipts() {
    run(|cx| async move {
        let timestamp = timestamp();
        let log = json!({"jsonrpc":"2.0","method":"notifications/message",
            "params":{"level":"info","data":"start"}});
        let progress = |value: u32| {
            json!({"jsonrpc":"2.0","method":"notifications/progress",
                "params":{"progressToken":"gateway-progress","progress":value}})
        };
        let receipt = task_response(2, "task", &task(&timestamp, "working"));
        let batch = format!("{log}\n{}\n{}\n{receipt}", progress(1), progress(2));
        for hold_call_flush in [false, true] {
            for (on_log, close) in [(true, false), (false, false), (true, true), (false, true)] {
                let output = Arc::new(StdMutex::new(NativeOutput {
                    hold_call_flush,
                    ..NativeOutput::default()
                }));
                let get = task_response(3, "complete", &task(&timestamp, "completed"));
                let client = native_task_client(&cx, &output, [batch.clone(), get], None).await;
                let (proxy, backend) = retained_proxy(client);
                let caller = McpRequestCancellation::new();
                let stop = if close { &backend.stop } else { &caller };
                let notifications = Arc::new(Notifications {
                    stop_on_log: on_log.then(|| stop.clone()),
                    stop_on_progress: (!on_log).then(|| stop.clone()),
                    ..Notifications::default()
                });
                let ctx = with_notifications(context(&cx, "owner"), &notifications)
                    .with_request_cancellation(caller.clone());
                let result = proxy.call_tool_final_outcome(&ctx, "work", json!({})).await;
                assert!(stop.is_cancel_requested());
                assert_eq!(caller.is_cancel_requested(), !close);
                assert_eq!(*notifications.logs.lock().unwrap(), ["start"]);
                if on_log {
                    assert!(notifications.progress.lock().unwrap().is_empty());
                } else {
                    assert_eq!(*notifications.progress.lock().unwrap(), ["1"]);
                }
                if hold_call_flush {
                    let FinalToolCallOutcome::Task(created) = result.unwrap() else {
                        panic!("expected the Task elected before the callback");
                    };
                    assert_eq!(created.task.base().task_id.as_str(), "upstream-only");
                    assert_native_request(&output, "tools/call", None);
                } else {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                    assert_native_request(&output, "tools/call", Some("notifications/cancelled"));
                }
                backend.close(&cx).await.unwrap();
            }
        }
    });
}

#[test]
fn native_async_stdio_proxy_stop_preserves_only_a_committed_task_creation_receipt() {
    run(|cx| async move {
        for task_receipt in [false, true] {
            let stop = McpRequestCancellation::new();
            let result = if task_receipt {
                task_response(2, "task", &task(&timestamp(), "working"))
            } else {
                serde_json::to_string(&response(2, json!({"resultType":"complete","content":[]})))
                    .unwrap()
            };
            let output = Arc::new(StdMutex::new(NativeOutput::default()));
            let client = native_task_client(&cx, &output, [result], Some(stop.clone())).await;
            let mut backend = ProxyMemoryClient::new(client).unwrap();
            // Publish the exact shared close signal during ingress, after the
            // native driver consumes the complete response but before the
            // proxy chooses its result. No caller cancellation is involved.
            backend.stop = stop.clone();
            let prepared = backend
                .prepare_native_memory_tasks_core_request()
                .unwrap()
                .unwrap();
            let ctx = context(&cx, "owner");
            let request = CoreRequest::decode(
                ProtocolEra::Modern2026,
                "tools/call",
                Some(&json!({
                    "name": "work",
                    "arguments": {},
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
                    Ok(CoreResult::Final(FinalCoreResult::ToolsCallTask { .. }))
                ));
            } else {
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
            }
            assert!(stop.is_cancel_requested());
            assert!(ctx.ensure_live().is_ok());
            assert!(backend.prepare_native_memory_request().is_err());
            backend.close(&cx).await.unwrap();
            let wire = String::from_utf8(output.lock().unwrap().bytes.clone()).unwrap();
            let methods: Vec<String> = wire
                .lines()
                .map(|line| serde_json::from_str::<JsonRpcRequest>(line).unwrap().method)
                .collect();
            assert_eq!(methods, ["server/discover", "tools/call"]);
        }
    });
}

#[test]
fn native_async_stdio_task_read_stops_with_its_log_callback() {
    run(|cx| async move {
        let completed = task(&timestamp(), "completed");
        let log = |data: &str| {
            json!({"jsonrpc":"2.0","method":"notifications/message",
                "params":{"level":"info","data":data}})
        };
        let first = log("first");
        let last = log("last");
        let reply = task_response(2, "complete", &completed);
        for hold_call_flush in [false, true] {
            for stop in [false, true] {
                let output = Arc::new(StdMutex::new(NativeOutput {
                    hold_call_flush,
                    ..NativeOutput::default()
                }));
                let batch = format!("{first}\n{last}\n{reply}");
                let next = task_response(3, "complete", &completed);
                let client = native_task_client(&cx, &output, [batch, next], None).await;
                let (proxy, backend) = retained_proxy(client);
                let notifications = Arc::new(Notifications {
                    stop_on_log: stop.then(|| backend.stop.clone()),
                    ..Notifications::default()
                });
                let ctx = with_notifications(context(&cx, "owner"), &notifications);
                let id = FinalTaskId::parse("upstream-only").unwrap();
                let result = proxy.get_final_task(&ctx, id.clone()).await;
                assert!(ctx.ensure_live().is_ok());
                if stop {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                    assert_eq!(*notifications.logs.lock().unwrap(), ["first"]);
                } else {
                    assert_eq!(result.unwrap().task.base().task_id, id);
                    assert_eq!(*notifications.logs.lock().unwrap(), ["first", "last"]);
                }
                let cancel = (stop && !hold_call_flush).then_some("notifications/cancelled");
                assert_native_request(&output, "tasks/get", cancel);
                backend.close(&cx).await.unwrap();
            }
        }
    });
}

#[test]
fn native_async_stdio_task_read_withholds_same_turn_cancelled_result_and_reuses_connection() {
    run(|cx| async move {
        let timestamp = timestamp();
        let cancellation = McpRequestCancellation::new();
        let output = Arc::new(StdMutex::new(NativeOutput::default()));
        let client = native_task_client(
            &cx,
            &output,
            [
                task_response(2, "complete", &task(&timestamp, "completed")),
                task_response(3, "complete", &task(&timestamp, "completed")),
            ],
            Some(cancellation.clone()),
        )
        .await;
        let (proxy, backend) = retained_proxy(client);
        let task_id = FinalTaskId::parse("upstream-only").unwrap();
        let ctx = context(&cx, "owner").with_request_cancellation(cancellation.clone());
        // This reader cancels exactly while returning the complete response
        // frame. A read conveys no new Task commitment that could override the
        // request's final cancellation fence.
        let error = proxy
            .get_final_task(&ctx, task_id.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert!(cancellation.is_cancel_requested());
        assert!(!cx.is_cancel_requested());

        // The fully consumed response needs no cancellation control. A fresh
        // caller can reuse the native connection and its monotonic allocator.
        let result = proxy
            .get_final_task(&context(&cx, "owner"), task_id)
            .await
            .unwrap();
        let Task::Completed { result, .. } = result.task else {
            panic!("completed native Task after a cancelled observation");
        };
        assert_eq!(serde_json::to_string(&result).unwrap(), EXACT_RESULT);
        backend.close(&cx).await.unwrap();
        let wire = String::from_utf8(output.lock().unwrap().bytes.clone()).unwrap();
        let requests: Vec<JsonRpcRequest> = wire
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let methods: Vec<&str> = requests
            .iter()
            .map(|request| request.method.as_str())
            .collect();
        assert_eq!(methods, ["server/discover", "tasks/get", "tasks/get"]);
        assert_eq!(requests[1].id, Some(RequestId::Number(2)));
        assert_eq!(requests[2].id, Some(RequestId::Number(3)));
    });
}

#[test]
fn native_memory_tasks_broker_open_failure_flushes_all_acquired_native_owners() {
    run(|cx| async move {
        for cancel_before_ack in [false, true] {
            let (client, mut first_peer) = connect(&cx, true, true).await;
            let (first_proxy, first_backend) = retained_proxy(client);
            let first = relay(&first_proxy);
            let (client, mut second_peer) = connect(&cx, true, true).await;
            let (second_proxy, second_backend) = retained_proxy(client);
            let second = relay(&second_proxy);
            let ctx = context(&cx, "owner");
            let snapshot = task(&timestamp(), "working");
            wire(&cx, &mut first_peer, &task_response(2, "task", &snapshot)).await;
            let (first_handle, _first_registration) =
                create_handle(&handler(&first_proxy, &first), &first, &ctx).await;
            receive(&cx, &mut first_peer, "tools/call", Some(2)).await;
            wire(&cx, &mut second_peer, &task_response(2, "task", &snapshot)).await;
            let (second_handle, _second_registration) =
                create_handle(&handler(&second_proxy, &second), &second, &ctx).await;
            receive(&cx, &mut second_peer, "tools/call", Some(2)).await;
            first.attach_route(second).unwrap();
            let mut requested = SubscriptionFilter::default();
            set_task_subscription_ids(&mut requested, vec![first_handle, second_handle]).unwrap();
            let delivery = crate::FinalSubscriptionTerminalDelivery::default();
            let mut opening = Box::pin(first.open_listener_with_native_cleanup_async(
                &ctx,
                requested,
                Some(&delivery),
            ));
            pending(opening.as_mut()).await;
            receive(&cx, &mut first_peer, "subscriptions/listen", Some(3)).await;
            assert!(
                delivery.has_native_proxy_cleanup(),
                "the acquired native receipt must be visible before any acknowledgement"
            );
            let accepted = filter(FinalTaskId::parse("upstream-only").unwrap());
            wire(&cx, &mut first_peer, &acknowledgement(3, &accepted)).await;
            pending(opening.as_mut()).await;
            receive(&cx, &mut second_peer, "subscriptions/listen", Some(3)).await;
            if cancel_before_ack {
                assert!(ctx.request_cancellation().cancel());
            } else {
                let widened = filter(FinalTaskId::parse("unrequested-task").unwrap());
                wire(&cx, &mut second_peer, &acknowledgement(3, &widened)).await;
            }
            let error = match opening.await {
                Ok(_) => panic!("the opening must fail before aggregate acknowledgement"),
                Err(error) => error,
            };
            assert_eq!(
                error.code,
                if cancel_before_ack {
                    McpErrorCode::RequestCancelled
                } else {
                    McpErrorCode::InvalidRequest
                }
            );
            // No subsequent request, listener poll or close may be needed to
            // retire either the previously admitted or currently failed owner.
            for peer in [&mut first_peer, &mut second_peer] {
                let cancelled = receive(&cx, peer, "notifications/cancelled", None).await;
                assert_eq!(cancelled.params.unwrap(), json!({"requestId":3}));
            }
            for backend in [&first_backend, &second_backend] {
                assert!(
                    !OwnedMutexGuard::lock(backend.client.clone(), &cx)
                        .await
                        .unwrap()
                        .is_closed(),
                    "a failed listener must not close a healthy physical connection"
                );
                backend.close(&cx).await.unwrap();
            }
            assert!(cx.checkpoint().is_ok());
        }
    });
}

#[test]
fn native_memory_tasks_single_route_publishes_cleanup_before_acknowledgement() {
    run(|cx| async move {
        for accept_task in [true, false] {
            let (client, mut peer) = connect(&cx, true, true).await;
            let (proxy, backend) = retained_proxy(client);
            let relay = relay(&proxy);
            let ctx = context(&cx, "owner");
            let snapshot = task(&timestamp(), "working");
            wire(&cx, &mut peer, &task_response(2, "task", &snapshot)).await;
            let (handle, _registration) =
                create_handle(&handler(&proxy, &relay), &relay, &ctx).await;
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            let delivery = crate::FinalSubscriptionTerminalDelivery::default();
            // A single native memory route returns its retained owner without
            // waiting for upstream acknowledgement, as before receipt wiring.
            let mut listener = relay
                .open_listener_with_native_cleanup_async(
                    &ctx,
                    filter(handle.clone()),
                    Some(&delivery),
                )
                .await
                .unwrap();
            receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;
            assert!(delivery.has_native_proxy_cleanup());
            let accepted = if accept_task {
                filter(FinalTaskId::parse("upstream-only").unwrap())
            } else {
                SubscriptionFilter::default()
            };
            wire(&cx, &mut peer, &acknowledgement(3, &accepted)).await;
            let cancellation = McpRequestCancellation::new();
            let ProxyFinalTaskListenerEvent::Acknowledged(accepted) =
                listener.next_async(&cx, &cancellation).await.unwrap()
            else {
                panic!("single-route acknowledgement remains observable by its caller");
            };
            assert_eq!(
                task_subscription_ids(&accepted).unwrap().unwrap(),
                if accept_task {
                    vec![handle]
                } else {
                    Vec::new()
                }
            );
            finish_proxy_task_listener(listener.as_mut()).await;
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap(), json!({"requestId":3}));
            assert!(!cancellation.is_cancel_requested());
            assert!(ctx.ensure_live().is_ok());
            backend.close(&cx).await.unwrap();
        }
    });
}
