//! Application middleware awaits policy and transforms on the native caller.

#![recursion_limit = "512"]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use asupersync::runtime::RuntimeBuilder;
use fastmcp_rust::memory::{MemoryTransport, create_memory_transport_pair_with_capacity};
use fastmcp_rust::{
    BoxFuture, CompleteResult, Content, Cx, FINAL_CLIENT_CAPABILITIES_META_KEY,
    FINAL_PROTOCOL_VERSION_META_KEY, FinalCallToolResult, FinalToolOutcome, Implementation,
    JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, JsonValue, McpContext, McpError,
    McpErrorCode, McpOutcome, McpResult, Middleware, MiddlewareDecision, OpenMetadata, Outcome,
    RequestId, ResultMeta, Tool, ToolExecutionMode, ToolHandler, TransportError, json, modern,
};

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Success,
    Reject,
    StripDiscriminator,
    StripMetadata,
    CancelRequest,
    CancelResponse,
}

#[derive(Default)]
struct State {
    events: Mutex<Vec<&'static str>>,
    request_context: Mutex<Option<McpContext>>,
    request_entered: AtomicBool,
    request_release: AtomicBool,
    response_entered: AtomicBool,
    response_release: AtomicBool,
    error_entered: AtomicBool,
    error_release: AtomicBool,
    request_dropped: AtomicUsize,
    response_dropped: AtomicUsize,
    handler_calls: AtomicUsize,
}

impl State {
    fn record(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }

    fn cancel_request(&self) {
        assert!(
            self.request_context
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .request_cancellation()
                .cancel()
        );
    }
}

struct Dropped<'a>(&'a AtomicUsize);

impl Drop for Dropped<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Release);
    }
}

async fn wait_for(cx: &Cx, condition: impl Fn() -> bool) {
    while !condition() {
        cx.checkpoint().expect("test caller remains live");
        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
    }
}

struct AsyncPolicy {
    state: Arc<State>,
    scenario: Scenario,
}

impl Middleware for AsyncPolicy {
    fn on_request(&self, _: &McpContext, _: &JsonRpcRequest) -> McpResult<MiddlewareDecision> {
        panic!("Arc forwarding must select the asynchronous request override");
    }

    fn on_response(
        &self,
        _: &McpContext,
        _: &JsonRpcRequest,
        _: JsonValue,
    ) -> McpResult<JsonValue> {
        panic!("Arc forwarding must select the asynchronous response override");
    }

    fn on_error(&self, _: &McpContext, _: &JsonRpcRequest, _: McpError) -> McpError {
        panic!("Arc forwarding must select the asynchronous error override");
    }

    fn on_request_async<'a>(
        &'a self,
        ctx: &'a McpContext,
        request: &'a JsonRpcRequest,
    ) -> BoxFuture<'a, McpResult<MiddlewareDecision>> {
        Box::pin(async move {
            if request.method != "tools/call" {
                return Ok(MiddlewareDecision::Continue);
            }
            assert_eq!(Cx::current().unwrap().task_id(), ctx.cx().task_id());
            assert!(ctx.cx().blocking_pool_handle().is_none());
            self.state.record("async:request");
            *self.state.request_context.lock().unwrap() = Some(ctx.clone());
            let _dropped = Dropped(&self.state.request_dropped);
            self.state.request_entered.store(true, Ordering::Release);
            wait_for(ctx.cx(), || {
                self.state.request_release.load(Ordering::Acquire)
            })
            .await;
            ctx.checkpoint()?;
            if self.scenario == Scenario::Reject {
                return Err(McpError::invalid_params(
                    "asynchronous policy refused the call",
                ));
            }
            Ok(MiddlewareDecision::Continue)
        })
    }

    fn on_response_async<'a>(
        &'a self,
        ctx: &'a McpContext,
        request: &'a JsonRpcRequest,
        mut response: JsonValue,
    ) -> BoxFuture<'a, McpResult<JsonValue>> {
        Box::pin(async move {
            if request.method != "tools/call" {
                return Ok(response);
            }
            self.state.record("async:response");
            let _dropped = Dropped(&self.state.response_dropped);
            self.state.response_entered.store(true, Ordering::Release);
            wait_for(ctx.cx(), || {
                self.state.response_release.load(Ordering::Acquire)
            })
            .await;
            ctx.checkpoint()?;
            match self.scenario {
                Scenario::StripDiscriminator => {
                    response.as_object_mut().unwrap().remove("resultType");
                }
                Scenario::StripMetadata => {
                    response.as_object_mut().unwrap().remove("_meta");
                }
                _ => response["content"][0]["text"] = json!("asynchronously transformed"),
            }
            Ok(response)
        })
    }

    fn on_error_async<'a>(
        &'a self,
        ctx: &'a McpContext,
        request: &'a JsonRpcRequest,
        error: McpError,
    ) -> BoxFuture<'a, McpError> {
        Box::pin(async move {
            if request.method == "tools/call" {
                self.state.record("async:error");
                self.state.error_entered.store(true, Ordering::Release);
                if ctx.ensure_live().is_ok() {
                    wait_for(ctx.cx(), || {
                        self.state.error_release.load(Ordering::Acquire)
                    })
                    .await;
                }
            }
            error
        })
    }
}

struct SyncObserver {
    state: Arc<State>,
    request: &'static str,
    response: &'static str,
    error: &'static str,
}

impl Middleware for SyncObserver {
    fn on_request(
        &self,
        _: &McpContext,
        request: &JsonRpcRequest,
    ) -> McpResult<MiddlewareDecision> {
        if request.method == "tools/call" {
            self.state.record(self.request);
        }
        Ok(MiddlewareDecision::Continue)
    }

    fn on_response(
        &self,
        _: &McpContext,
        request: &JsonRpcRequest,
        response: JsonValue,
    ) -> McpResult<JsonValue> {
        if request.method == "tools/call" {
            self.state.record(self.response);
        }
        Ok(response)
    }

    fn on_error(&self, _: &McpContext, request: &JsonRpcRequest, error: McpError) -> McpError {
        if request.method == "tools/call" {
            self.state.record(self.error);
        }
        error
    }
}

struct ProbeTool(Arc<State>);

impl ToolHandler for ProbeTool {
    fn definition(&self) -> Tool {
        serde_json::from_value(json!({
            "name": "probe", "inputSchema": {"type": "object"}
        }))
        .unwrap()
    }

    fn execution_mode(&self) -> ToolExecutionMode {
        ToolExecutionMode::Async
    }

    fn call(&self, _: &McpContext, _: JsonValue) -> McpResult<Vec<Content>> {
        panic!("modern native serving must use the final asynchronous handler");
    }

    fn call_final_outcome_async<'a>(
        &'a self,
        ctx: &'a McpContext,
        _: JsonValue,
    ) -> BoxFuture<'a, McpOutcome<FinalToolOutcome>> {
        Box::pin(async move {
            assert!(ctx.cx().blocking_pool_handle().is_none());
            self.0.handler_calls.fetch_add(1, Ordering::AcqRel);
            self.0.record("handler");
            asupersync::runtime::yield_now().await;
            let metadata = OpenMetadata::try_from_entries([(
                "example.test/source".to_owned(),
                json!({"approved": true}),
            )])
            .unwrap();
            Outcome::Ok(FinalToolOutcome::Complete(CompleteResult::new(
                FinalCallToolResult {
                    content: vec![
                        serde_json::from_value(json!({
                            "type": "text", "text": "canonical handler result"
                        }))
                        .unwrap(),
                    ],
                    is_error: false,
                    structured_content: None,
                },
                ResultMeta::server_generated(Implementation {
                    name: "public-async-middleware".to_owned(),
                    version: "1".to_owned(),
                    title: None,
                    description: None,
                    website_url: None,
                    icons: Vec::new(),
                    additional: BTreeMap::new(),
                })
                .with_metadata(metadata),
            )))
        })
    }
}

fn request(id: i64, method: &str, mut params: JsonValue) -> JsonRpcMessage {
    params["_meta"] = json!({
        FINAL_PROTOCOL_VERSION_META_KEY: modern::PROTOCOL_VERSION,
        FINAL_CLIENT_CAPABILITIES_META_KEY: {},
    });
    JsonRpcMessage::Request(JsonRpcRequest::new(method, Some(params), id))
}

async fn response(cx: &Cx, peer: &mut MemoryTransport, id: i64) -> JsonRpcResponse {
    let JsonRpcMessage::Response(response) = peer.recv_async(cx).await.unwrap() else {
        panic!("expected a terminal response for {id}");
    };
    assert_eq!(response.id, Some(RequestId::Number(id)));
    response
}

async fn assert_no_response(cx: &Cx, peer: &mut MemoryTransport) {
    let mut receiving = Box::pin(peer.recv_async(cx));
    assert!(
        poll_fn(|task| Poll::Ready(receiving.as_mut().poll(task)))
            .await
            .is_pending()
    );
}

fn run(scenario: Scenario) {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        asupersync::time::timeout(cx.now(), Duration::from_secs(8), async {
            let state = Arc::new(State::default());
            let policy = Arc::new(AsyncPolicy {
                state: Arc::clone(&state),
                scenario,
            });
            let server = modern::ServerBuilder::new("public-async-middleware", "1")
                .tool(ProbeTool(Arc::clone(&state)))
                .middleware(SyncObserver {
                    state: Arc::clone(&state),
                    request: "outer:request",
                    response: "outer:response",
                    error: "outer:error",
                })
                .middleware(policy)
                .middleware(SyncObserver {
                    state: Arc::clone(&state),
                    request: "inner:request",
                    response: "inner:response",
                    error: "inner:error",
                })
                .build();
            let (mut peer, transport) = create_memory_transport_pair_with_capacity(1);
            let mut serving = cx
                .spawn(
                    move |serve_cx| async move { server.serve_memory(&serve_cx, transport).await },
                )
                .unwrap();
            peer.send_async(&cx, &request(1, "server/discover", json!({})))
                .await
                .unwrap();
            assert!(response(&cx, &mut peer, 1).await.error.is_none());
            peer.send_async(
                &cx,
                &request(
                    2,
                    "tools/call",
                    json!({
                        "name": "probe", "arguments": {}
                    }),
                ),
            )
            .await
            .unwrap();

            wait_for(&cx, || state.request_entered.load(Ordering::Acquire)).await;
            assert_eq!(state.handler_calls.load(Ordering::Acquire), 0);
            assert_no_response(&cx, &mut peer).await;
            let mut sibling = cx
                .spawn(|sibling_cx| async move {
                    asupersync::time::sleep(sibling_cx.now(), Duration::from_millis(2)).await;
                    sibling_cx.checkpoint().unwrap();
                })
                .unwrap();
            sibling.join(&cx).await.unwrap();
            assert_eq!(state.handler_calls.load(Ordering::Acquire), 0);

            if scenario == Scenario::CancelRequest {
                state.cancel_request();
            } else {
                state.request_release.store(true, Ordering::Release);
                if scenario != Scenario::Reject {
                    wait_for(&cx, || state.response_entered.load(Ordering::Acquire)).await;
                    assert_eq!(state.handler_calls.load(Ordering::Acquire), 1);
                    assert_no_response(&cx, &mut peer).await;
                    if scenario == Scenario::CancelResponse {
                        state.cancel_request();
                    } else {
                        state.response_release.store(true, Ordering::Release);
                    }
                }
            }
            if matches!(
                scenario,
                Scenario::Reject | Scenario::StripDiscriminator | Scenario::StripMetadata
            ) {
                wait_for(&cx, || state.error_entered.load(Ordering::Acquire)).await;
                assert_no_response(&cx, &mut peer).await;
                state.error_release.store(true, Ordering::Release);
            }
            let terminal = response(&cx, &mut peer, 2).await;
            if scenario == Scenario::Success {
                assert!(terminal.error.is_none(), "{:?}", terminal.error);
                let result = terminal.result.unwrap();
                assert_eq!(result["resultType"], "complete");
                assert_eq!(result["content"][0]["text"], "asynchronously transformed");
                assert_eq!(
                    result["_meta"]["example.test/source"],
                    json!({"approved": true})
                );
                assert_eq!(
                    result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
                    "public-async-middleware"
                );
            } else {
                assert!(terminal.result.is_none());
                let expected = match scenario {
                    Scenario::Reject => McpErrorCode::InvalidParams,
                    Scenario::CancelRequest | Scenario::CancelResponse => {
                        McpErrorCode::RequestCancelled
                    }
                    _ => McpErrorCode::InternalError,
                };
                assert_eq!(
                    terminal.error.unwrap().code.as_i32(),
                    Some(i32::from(expected))
                );
            }
            let expected: &[&str] = match scenario {
                Scenario::Reject | Scenario::CancelRequest => &[
                    "outer:request",
                    "async:request",
                    "async:error",
                    "outer:error",
                ],
                Scenario::CancelResponse => &[
                    "outer:request",
                    "async:request",
                    "inner:request",
                    "handler",
                    "inner:response",
                    "async:response",
                    "inner:error",
                    "async:error",
                    "outer:error",
                ],
                Scenario::Success => &[
                    "outer:request",
                    "async:request",
                    "inner:request",
                    "handler",
                    "inner:response",
                    "async:response",
                    "outer:response",
                ],
                Scenario::StripDiscriminator | Scenario::StripMetadata => &[
                    "outer:request",
                    "async:request",
                    "inner:request",
                    "handler",
                    "inner:response",
                    "async:response",
                    "outer:response",
                    "inner:error",
                    "async:error",
                    "outer:error",
                ],
            };
            assert_eq!(state.events.lock().unwrap().as_slice(), expected);
            assert_eq!(state.request_dropped.load(Ordering::Acquire), 1);
            assert_eq!(
                state.response_dropped.load(Ordering::Acquire),
                usize::from(!matches!(
                    scenario,
                    Scenario::Reject | Scenario::CancelRequest
                ))
            );
            assert_eq!(
                state.handler_calls.load(Ordering::Acquire),
                usize::from(!matches!(
                    scenario,
                    Scenario::Reject | Scenario::CancelRequest
                ))
            );
            // A refused/cancelled application call does not cancel its caller
            // or poison the native connection for the next independent request.
            peer.send_async(&cx, &request(3, "tools/list", json!({})))
                .await
                .unwrap();
            assert!(response(&cx, &mut peer, 3).await.error.is_none());
            assert!(cx.checkpoint().is_ok());
            let (mut input, output) = peer.into_split();
            drop(output);
            assert!(matches!(
                input.recv_async(&cx).await,
                Err(TransportError::Closed)
            ));
            serving.join(&cx).await.unwrap().unwrap();
        })
        .await
        .expect("asynchronous middleware must make bounded caller-runtime progress");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn native_async_middleware_awaits_policy_and_transform_without_blocking_workers() {
    run(Scenario::Success);
}

#[test]
fn native_async_policy_refusal_unwinds_only_entered_middleware() {
    run(Scenario::Reject);
}

#[test]
fn native_async_response_cannot_remove_result_discriminator() {
    run(Scenario::StripDiscriminator);
}

#[test]
fn native_async_response_cannot_remove_present_result_metadata() {
    run(Scenario::StripMetadata);
}

#[test]
fn native_async_request_cancellation_drops_policy_before_handler_entry() {
    run(Scenario::CancelRequest);
}

#[test]
fn native_async_response_cancellation_drops_transform_before_commit() {
    run(Scenario::CancelResponse);
}
