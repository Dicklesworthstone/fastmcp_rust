//! Consumer-position integration test for caller-supplied channel transports
//! (FrankenOS UCR-16 / GitHub #117).
//!
//! Uses only the published `fastmcp_rust` facade (plus the caller-owned
//! `asupersync` runtime) to verify:
//! - Caller-supplied bounded `ChannelSender` / `ChannelReceiver` channels wired
//!   via `MemoryTransport::from_channels` with explicit `ChannelFrame` framing,
//!   symmetric `max_message_size` limits, backpressure, and disconnect handling.
//! - Bidirectional versioned MCP 2026-07-28 requests (client -> server tool
//!   calls and server -> client reverse sampling), mismatched reply correlation
//!   ID rejection, and cancellation during mid-flight transport loss.
//! - Full lifecycle (`server/discover` / `initialize`, `tools/list`,
//!   `tools/call`, cancellation), capability denial hiding a tool from
//!   discovery and refusing direct calls, and alias behavior (mounted tool
//!   prefixes and non-final protocol-version metadata alias refusal).
//! - Independent testability of server mode and client mode over raw
//!   caller-supplied `ChannelFrame` endpoints.

#![recursion_limit = "512"]
#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use asupersync::runtime::RuntimeBuilder;
use fastmcp_rust::memory::{ChannelFrame, MemoryTransport, channel};
use fastmcp_rust::modern::{ReverseRequestHandlers, ServerBuilder as ModernServerBuilder};
use fastmcp_rust::{
    BoxFuture, ClientCapabilities, ClientInfo, CodecError, CompleteResult, CoreResult, Cx,
    FINAL_CLIENT_CAPABILITIES_META_KEY, FINAL_PROTOCOL_VERSION_META_KEY, FinalCoreResult,
    FinalSamplingContextExt, FinalToolOutcome, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse,
    JsonValue, McpContext, McpError, McpErrorCode, McpRequestCancellation, McpResult,
    MemoryRequestEvent, Middleware, MiddlewareDecision, MrtrCompletedInputs, OpenMetadata,
    RequestId, ResultMeta, Transport, TransportError, TransportSendError, json, modern, serde_json,
    tool,
};

#[tool]
async fn echo_tool(ctx: &McpContext, value: String) -> McpResult<String> {
    ctx.checkpoint()?;
    Ok(value)
}

#[tool]
async fn secret_tool(ctx: &McpContext) -> McpResult<String> {
    ctx.checkpoint()?;
    Ok("classified-output".to_owned())
}

#[tool]
async fn deny_secret_capability(ctx: &McpContext) -> McpResult<bool> {
    ctx.checkpoint()?;
    Ok(ctx.disable_tool("secret_tool"))
}

#[tool]
async fn mounted_tool(ctx: &McpContext, input: String) -> McpResult<String> {
    ctx.checkpoint()?;
    Ok(format!("mounted:{input}"))
}

#[tool]
async fn slow_cancellable_tool(ctx: &McpContext) -> McpResult<String> {
    for _ in 0..200 {
        ctx.checkpoint()?;
        asupersync::time::sleep(ctx.cx().now(), Duration::from_millis(2)).await;
    }
    Ok("completed-without-cancel".to_owned())
}

#[tool]
#[allow(clippy::unused_async)]
async fn interactive_sampling_tool(
    ctx: &McpContext,
    subject: String,
    completed_inputs: Option<&MrtrCompletedInputs>,
) -> McpResult<fastmcp_rust::FinalToolOutcome> {
    ctx.checkpoint()?;
    let Some(inputs) = completed_inputs else {
        return Ok(FinalToolOutcome::InputRequired(
            ctx.final_sampling(
                "sample",
                serde_json::from_value(json!({
                    "messages": [{
                        "role": "user",
                        "content": {"type": "text", "text": subject},
                    }],
                    "maxTokens": 16,
                }))
                .unwrap(),
            )?
            .into_input_required()?,
        ));
    };
    let sample = inputs
        .sampling("sample")?
        .ok_or_else(|| McpError::internal_error("missing admitted sample"))?;
    Ok(FinalToolOutcome::Complete(CompleteResult::new(
        serde_json::from_value(json!({
            "content": [{"type": "text", "text": format!("{subject}:{}", sample.model)}],
            "isError": false,
        }))
        .unwrap(),
        ResultMeta::empty(),
    )))
}

async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
    assert!(
        poll_fn(|task| Poll::Ready(future.as_mut().poll(task)))
            .await
            .is_pending()
    );
}

fn sampling_handlers(calls: &Arc<AtomicUsize>) -> ReverseRequestHandlers {
    let counter = Arc::clone(calls);
    ReverseRequestHandlers::new().with_modern_sampling_create_message(move |cx, _, params| {
        let calls = Arc::clone(&counter);
        Box::pin(async move {
            assert_eq!(serde_json::to_value(params).unwrap()["maxTokens"], 16);
            calls.fetch_add(1, Ordering::AcqRel);
            asupersync::runtime::yield_now().await;
            cx.checkpoint().map_err(|_| McpError::request_cancelled())?;
            Ok(serde_json::from_value(json!({
                "role": "assistant",
                "model": "nerve-client-model",
                "content": {"type": "text", "text": "reverse-sampled"},
            }))
            .unwrap())
        })
    })
}

struct CapabilityGateMiddleware {
    secret_allowed: Arc<AtomicBool>,
}

impl Middleware for CapabilityGateMiddleware {
    fn on_request_async<'a>(
        &'a self,
        ctx: &'a McpContext,
        request: &'a JsonRpcRequest,
    ) -> BoxFuture<'a, McpResult<MiddlewareDecision>> {
        Box::pin(async move {
            ctx.checkpoint()?;
            if !self.secret_allowed.load(Ordering::Acquire)
                && request.method == "tools/call"
                && request
                    .params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(JsonValue::as_str)
                    == Some("secret_tool")
            {
                return Err(McpError::invalid_params(
                    "capability denied: secret_tool is hidden",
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
            ctx.checkpoint()?;
            if !self.secret_allowed.load(Ordering::Acquire)
                && request.method == "tools/list"
                && let Some(tools) = response.get_mut("tools").and_then(JsonValue::as_array_mut)
            {
                tools.retain(|tool| {
                    tool.get("name").and_then(JsonValue::as_str) != Some("secret_tool")
                });
            }
            Ok(response)
        })
    }
}

fn build_modern_test_server(
    stopped: Arc<AtomicBool>,
    secret_allowed: Arc<AtomicBool>,
) -> modern::Server {
    let subserver = ModernServerBuilder::new("mounted-sub", "1.0.0")
        .tool(MountedTool)
        .build();
    ModernServerBuilder::new("ucr16-server", "1.0.0")
        .tool(EchoTool)
        .tool(SecretTool)
        .tool(DenySecretCapability)
        .tool(SlowCancellableTool)
        .tool(InteractiveSamplingTool)
        .mount_tools(subserver, Some("alias_ns"))
        .middleware(CapabilityGateMiddleware { secret_allowed })
        .on_shutdown(move || stopped.store(true, Ordering::Release))
        .build()
}

fn make_caller_channel_pair(capacity: usize) -> (MemoryTransport, MemoryTransport) {
    let (c2s_tx, c2s_rx) = channel(capacity);
    let (s2c_tx, s2c_rx) = channel(capacity);
    (
        MemoryTransport::from_channels(c2s_tx, s2c_rx),
        MemoryTransport::from_channels(s2c_tx, c2s_rx),
    )
}

#[test]
fn ucr16_channel_errors_keep_unsent_documents_private_and_recoverable() {
    use asupersync::channel::mpsc::SendError;

    fn inspect(value: &str) -> Result<[String; 4], &'static str> {
        let (sender, mut receiver) = channel(1);
        let first = br#"{"jsonrpc":"2.0","method":"ping","id":1}"#;
        let queued = ChannelFrame::from_json_bytes(first.as_slice()).unwrap();
        sender.try_send(queued).unwrap();

        let source = json!({"jsonrpc":"2.0","id":2,"result":{"text":value}}).to_string();
        let frame = ChannelFrame::from_json_bytes(source.as_bytes()).unwrap();
        let full = sender.try_send(frame).unwrap_err();
        let compact = format!("{full:?}");
        let pretty = format!("{full:#?}");
        let SendError::Full(unsent) = full else {
            return Err("the occupied slot must refuse the second send");
        };
        assert_eq!(unsent.as_bytes(), source.as_bytes());
        assert_eq!(receiver.try_recv().unwrap().as_bytes(), first);
        sender.try_send(unsent).unwrap();
        let received = receiver.try_recv().unwrap();
        assert_eq!(received.as_bytes(), source.as_bytes());

        drop(receiver);
        let lost = sender.try_send(received).unwrap_err();
        let diagnostics = [compact, pretty, format!("{lost:?}"), format!("{lost:#?}")];
        assert!(matches!(
            lost,
            SendError::Disconnected(frame) if frame.as_bytes() == source.as_bytes()
        ));
        assert!(diagnostics.iter().all(|text| text.len() < 256));
        Ok(diagnostics)
    }

    let left = inspect(&"a".repeat(4096)).unwrap();
    let right = inspect(&"b".repeat(4096)).unwrap();
    assert_eq!(left, right);
}

#[test]
fn ucr16_caller_supplied_channel_framing_backpressure_and_disconnect() {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let (c2s_tx, c2s_rx) = channel(1);
        let (s2c_tx, s2c_rx) = channel(1);

        let sample_req = JsonRpcMessage::Request(JsonRpcRequest::new(
            "nerve/check",
            Some(json!({"key": "value"})),
            1_i64,
        ));
        let frame = ChannelFrame::encode(&sample_req).expect("valid request frames cleanly");
        let limit = frame.len();

        // Explicit framing validation: empty, embedded CR/LF, invalid JSON-RPC,
        // and oversized frames are rejected before queueing.
        assert!(ChannelFrame::from_json_bytes(Vec::new()).is_err());
        let mut with_lf = frame.as_bytes().to_vec();
        with_lf.push(b'\n');
        assert!(ChannelFrame::from_json_bytes(with_lf).is_err());
        assert!(ChannelFrame::from_json_bytes(br#"{"jsonrpc":"1.0"}"#.to_vec()).is_err());
        assert!(matches!(
            ChannelFrame::from_json_bytes_with_max_size(frame.as_bytes().to_vec(), limit - 1),
            Err(TransportError::Codec(CodecError::MessageTooLarge(n))) if n == limit
        ));

        let mut client =
            MemoryTransport::from_channels(c2s_tx, s2c_rx).with_max_message_size(limit);
        let mut server =
            MemoryTransport::from_channels(s2c_tx.clone(), c2s_rx).with_max_message_size(limit);

        // Capacity-1 backpressure before commit.
        client.send(&cx, &sample_req).unwrap();
        assert!(matches!(
            client.send_with_commit_status(&cx, &sample_req),
            Err(TransportSendError::BackpressureBeforeCommit(_))
        ));
        let received = server.recv_async(&cx).await.unwrap();
        assert!(matches!(received, JsonRpcMessage::Request(_)));

        // Direct caller-injected oversized frame is rejected symmetrically on ingress.
        let big_reply = ChannelFrame::encode(&JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(1),
            json!({"oversized": "z".repeat(limit + 32)}),
        )))
        .unwrap();
        s2c_tx.try_send(big_reply).unwrap();
        assert!(matches!(
            client.recv_async(&cx).await,
            Err(TransportError::Codec(CodecError::MessageTooLarge(n))) if n > limit
        ));
        assert!(!client.is_closed());

        // Dropping all senders cleanly closes the receiver.
        drop(s2c_tx);
        drop(server);
        assert!(matches!(
            client.recv_async(&cx).await,
            Err(TransportError::Closed)
        ));
        assert!(client.is_closed());
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn ucr16_bidirectional_versioned_requests_mismatched_reply_id_and_cancel_on_loss() {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        asupersync::time::timeout(cx.now(), Duration::from_secs(8), async {
            // Wire client and server through caller-supplied directional channels
            // with an explicit Nerve-style frame bridge between them so we can
            // inspect every frame and inject faults directly on the caller channels.
            let (c_to_bridge_tx, mut c_to_bridge_rx) = channel(1);
            let (bridge_to_c_tx, bridge_to_c_rx) = channel(1);
            let (bridge_to_s_tx, bridge_to_s_rx) = channel(1);
            let (s_to_bridge_tx, mut s_to_bridge_rx) = channel(1);

            let client_transport = MemoryTransport::from_channels(c_to_bridge_tx, bridge_to_c_rx);
            let server_transport = MemoryTransport::from_channels(s_to_bridge_tx, bridge_to_s_rx);

            let stopped = Arc::new(AtomicBool::new(false));
            let secret_allowed = Arc::new(AtomicBool::new(true));
            let server = build_modern_test_server(Arc::clone(&stopped), secret_allowed);
            let mut serving = cx
                .spawn(move |serve_cx| async move {
                    server.serve_memory(&serve_cx, server_transport).await
                })
                .unwrap();

            let reverse_calls = Arc::new(AtomicUsize::new(0));
            let caps: ClientCapabilities = serde_json::from_value(json!({
                "sampling": {},
                "roots": {},
            }))
            .unwrap();
            let builder = modern::MemoryClient::builder(ClientInfo {
                name: "ucr16-nerve-client".to_owned(),
                version: "1.0.0".to_owned(),
            })
            .capabilities(caps)
            .reverse_request_handlers(sampling_handlers(&reverse_calls));

            // 1. Handshake (`server/discover`) across caller-supplied channels.
            let mut connecting = Box::pin(builder.connect(&cx, client_transport));
            assert_pending(connecting.as_mut()).await;

            let discover_frame = c_to_bridge_rx.recv(&cx).await.unwrap();
            let discover_json: JsonValue =
                serde_json::from_slice(discover_frame.as_bytes()).unwrap();
            assert_eq!(discover_json["method"], "server/discover");
            assert_eq!(
                discover_json["params"]["_meta"][FINAL_PROTOCOL_VERSION_META_KEY],
                modern::PROTOCOL_VERSION
            );
            bridge_to_s_tx.send(&cx, discover_frame).await.unwrap();
            let discover_reply = s_to_bridge_rx.recv(&cx).await.unwrap();
            bridge_to_c_tx.send(&cx, discover_reply).await.unwrap();
            let mut client = connecting.await.unwrap();

            // 2. Neither a string alias nor another numeric ID may complete
            //    the live call, even with an exact copy of the server result.
            let live = McpRequestCancellation::new();
            let mut exec = client
                .execute_core(
                    &cx,
                    &live,
                    "tools/call",
                    json!({"name": "echo_tool", "arguments": {"value": "nerve-ok"}}),
                )
                .await
                .unwrap();

            let call_frame = c_to_bridge_rx.recv(&cx).await.unwrap();
            let call_json: JsonValue = serde_json::from_slice(call_frame.as_bytes()).unwrap();
            let call_id = call_json["id"].as_i64().unwrap();
            assert_eq!(exec.request_id(), &RequestId::Number(call_id));
            assert_eq!(
                call_json["params"]["_meta"][FINAL_PROTOCOL_VERSION_META_KEY],
                modern::PROTOCOL_VERSION
            );
            bridge_to_s_tx.send(&cx, call_frame).await.unwrap();
            let real_reply = s_to_bridge_rx
                .recv(&cx)
                .await
                .unwrap()
                .into_received_frame()
                .unwrap();
            assert!(matches!(
                real_reply.message(),
                JsonRpcMessage::Response(reply) if reply.id.as_ref() == Some(exec.request_id())
            ));
            let raw = real_reply.raw_result().unwrap();
            assert_ne!(call_id, 999);
            let wrong_number = ChannelFrame::from_json_bytes(
                format!(r#"{{"jsonrpc":"2.0","result":{raw},"id":999}}"#).into_bytes(),
            )
            .unwrap();

            let wrong_string_id = ChannelFrame::from_json_bytes(
                format!(
                    r#"{{"jsonrpc":"2.0","id":"{call_id}","result":{{"resultType":"complete","content":[{{"type":"text","text":"spoofed"}}],"isError":false}}}}"#
                )
                .into_bytes(),
            )
            .unwrap();
            bridge_to_c_tx.send(&cx, wrong_string_id).await.unwrap();

            let mut waiting_reply = Box::pin(async {
                loop {
                    if let MemoryRequestEvent::Result(result) = client
                        .next_event(&cx, &live, &mut exec)
                        .await
                        .unwrap()
                        .expect("the echo call ended without a result")
                    {
                        return *result;
                    }
                }
            });
            // Each try_send proves the preceding mismatch left the one slot
            // free. The original waiter must still be pending after each.
            assert_pending(waiting_reply.as_mut()).await;
            bridge_to_c_tx.try_send(wrong_number).unwrap();
            assert_pending(waiting_reply.as_mut()).await;
            bridge_to_c_tx
                .try_send(ChannelFrame::from_frame(real_reply))
                .unwrap();
            let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) =
                waiting_reply.await
            else {
                panic!("expected final tool call result");
            };
            assert_eq!(
                serde_json::to_value(result.payload).unwrap()["content"][0]["text"],
                "nerve-ok"
            );
            let end = client.next_event(&cx, &live, &mut exec).await.unwrap();
            assert!(end.is_none());
            let mismatches = client.take_uncorrelated_responses();
            assert_eq!(mismatches.len(), 2);
            assert_eq!(mismatches[0].id, Some(RequestId::String(call_id.to_string())));
            assert_eq!(
                mismatches[0].result.as_ref().unwrap()["content"][0]["text"],
                "spoofed"
            );
            assert_eq!(mismatches[1].id, Some(RequestId::Number(999)));
            assert_eq!(
                mismatches[1].result.as_ref().unwrap()["content"][0]["text"],
                "nerve-ok"
            );
            assert!(client.take_uncorrelated_responses().is_empty());

            // 3. Bidirectional versioned request: server initiates sampling
            //    input-required round back to client over the same channels.
            let bidir_result = {
                let mut bidir = Box::pin(client.call_tool(
                    &cx,
                    &live,
                    "interactive_sampling_tool",
                    json!({"subject": "nerve"}),
                ));
                // Drive the caller and the bridge together. A yielding sampling
                // handler must get another poll before publishing the continuation.
                let mut previous_id = call_id;
                for continuation in [false, true] {
                    let mut incoming = std::pin::pin!(c_to_bridge_rx.recv(&cx));
                    let frame = poll_fn(|task| {
                        assert!(
                            bidir.as_mut().poll(task).is_pending(),
                            "sampling call ended before publication (continuation={continuation})"
                        );
                        incoming.as_mut().poll(task)
                    })
                    .await
                    .unwrap();
                    let request: JsonValue = serde_json::from_slice(frame.as_bytes()).unwrap();
                    assert_eq!(request["method"], "tools/call");
                    let id = request["id"].as_i64().unwrap();
                    assert_ne!(id, previous_id);
                    previous_id = id;
                    let params = &request["params"];
                    assert_eq!(params["name"], "interactive_sampling_tool");
                    assert_eq!(params["arguments"]["subject"], "nerve");
                    assert_eq!(
                        params["_meta"]["io.modelcontextprotocol/protocolVersion"],
                        "2026-07-28"
                    );
                    if continuation {
                        assert_eq!(
                            params["inputResponses"]["sample"]["model"],
                            "nerve-client-model"
                        );
                    } else {
                        assert!(params.get("inputResponses").is_none());
                    }
                    bridge_to_s_tx.send(&cx, frame).await.unwrap();

                    let reply = s_to_bridge_rx.recv(&cx).await.unwrap();
                    let response: JsonValue = serde_json::from_slice(reply.as_bytes()).unwrap();
                    assert_eq!(response["id"], id);
                    let result = &response["result"];
                    if continuation {
                        assert_eq!(result["resultType"], "complete");
                    } else {
                        assert_eq!(result["resultType"], "input_required");
                        assert_eq!(
                            result["inputRequests"]["sample"]["method"],
                            "sampling/createMessage"
                        );
                    }
                    bridge_to_c_tx.send(&cx, reply).await.unwrap();
                }
                bidir.await.unwrap()
            };
            assert_eq!(reverse_calls.load(Ordering::Acquire), 1);
            let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = bidir_result else {
                panic!("expected complete bidirectional tool result");
            };
            assert_eq!(
                serde_json::to_value(result.payload).unwrap()["content"][0]["text"],
                "nerve:nerve-client-model"
            );

            // 4. Cancel during mid-flight transport loss: start an in-flight
            //    request, cancel its owner token AND drop the bridge channels.
            let cancel_owner = McpRequestCancellation::new();
            let mut in_flight = client
                .execute_core(&cx, &cancel_owner, "tools/list", json!({}))
                .await
                .unwrap();
            let list_frame = c_to_bridge_rx.recv(&cx).await.unwrap();
            bridge_to_s_tx.send(&cx, list_frame).await.unwrap();
            let _held_reply = s_to_bridge_rx.recv(&cx).await.unwrap();

            {
                let mut waiting = Box::pin(client.next_event(&cx, &live, &mut in_flight));
                assert_pending(waiting.as_mut()).await;
                cancel_owner.cancel();
                // Simulate sudden transport loss across both directions.
                drop(bridge_to_c_tx);
                drop(c_to_bridge_rx);
                drop(bridge_to_s_tx);
                drop(s_to_bridge_rx);

                let err = waiting.await.expect_err("cancelled request must fail");
                assert_eq!(err.code, McpErrorCode::RequestCancelled);
            }
            assert!(!live.is_cancel_requested());
            let end = client.next_event(&cx, &live, &mut in_flight).await.unwrap();
            assert!(end.is_none());

            client.close(&cx).unwrap();
            serving.join(&cx).await.unwrap().unwrap();
            assert!(stopped.load(Ordering::Acquire));
        })
        .await
        .expect("bidirectional channel test timed out");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn ucr16_initialize_discover_tool_call_cancel_capability_denial_and_alias() {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                // --- Part A: Modern 2026-07-28 over caller-supplied channel pair ---
                let (client_transport, server_transport) = make_caller_channel_pair(1);
                let stopped = Arc::new(AtomicBool::new(false));
                let secret_allowed = Arc::new(AtomicBool::new(true));
                let server =
                    build_modern_test_server(Arc::clone(&stopped), Arc::clone(&secret_allowed));
                let mut serving = cx
                    .spawn(move |serve_cx| async move {
                        server.serve_memory(&serve_cx, server_transport).await
                    })
                    .unwrap();

                let mut client = modern::MemoryClient::connect(
                    &cx,
                    client_transport,
                    ClientInfo {
                        name: "ucr16-lifecycle-client".to_owned(),
                        version: "1.0.0".to_owned(),
                    },
                    ClientCapabilities::default(),
                )
                .await
                .unwrap();
                assert!(
                    client
                        .server_discovery()
                        .supported_versions()
                        .iter()
                        .any(|v| v == modern::PROTOCOL_VERSION)
                );

                let cancel = McpRequestCancellation::new();
                // Discovery lists echo_tool, secret_tool, and the mounted prefixed alias.
                let CoreResult::Final(FinalCoreResult::ToolsList { result: before, .. }) =
                    client.list_tools(&cx, &cancel, None).await.unwrap()
                else {
                    panic!("expected final tools/list result");
                };
                let names_before: Vec<String> = before
                    .payload
                    .tools
                    .iter()
                    .map(|t| t.name.clone())
                    .collect();
                assert!(names_before.iter().any(|n| n == "echo_tool"));
                assert!(names_before.iter().any(|n| n == "secret_tool"));
                assert!(
                    names_before.iter().any(|n| n == "alias_ns/mounted_tool"),
                    "mounted prefix alias must appear in discovery: {names_before:?}"
                );
                assert!(
                    !names_before.iter().any(|n| n == "mounted_tool"),
                    "unprefixed mounted tool must not leak past prefix alias"
                );

                // Call mounted prefixed alias tool; confirm unprefixed name is refused.
                let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = client
                    .call_tool(
                        &cx,
                        &cancel,
                        "alias_ns/mounted_tool",
                        json!({"input": "ok"}),
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected mounted alias tool result");
                };
                assert_eq!(
                    serde_json::to_value(result.payload).unwrap()["content"][0]["text"],
                    "mounted:ok"
                );
                assert!(
                    client
                        .call_tool(&cx, &cancel, "mounted_tool", json!({"input": "nope"}))
                        .await
                        .is_err()
                );

                // Non-final protocol-version metadata alias is rejected as a modern
                // protocol version field.
                let aliased_meta: OpenMetadata = serde_json::from_value(json!({
                    "protocolVersion": "2025-11-25",
                    FINAL_CLIENT_CAPABILITIES_META_KEY: {},
                }))
                .unwrap();
                assert_eq!(
                    aliased_meta.protocol_version().unwrap(),
                    None,
                    "non-final protocolVersion alias must never become the final version field"
                );

                // Cancellation of an in-flight tool call over the channel pair.
                let slow_cancel = McpRequestCancellation::new();
                let mut slow_exec = client
                    .execute_core(
                        &cx,
                        &slow_cancel,
                        "tools/call",
                        json!({"name": "slow_cancellable_tool", "arguments": {}}),
                    )
                    .await
                    .unwrap();
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
                slow_cancel.cancel();
                let cancel_err = loop {
                    match client.next_event(&cx, &cancel, &mut slow_exec).await {
                        Ok(Some(_)) => continue,
                        Ok(None) => panic!("cancelled slow tool unexpectedly ended without error"),
                        Err(err) => break err,
                    }
                };
                assert_eq!(cancel_err.code, McpErrorCode::RequestCancelled);

                // Deny capability (`secret_tool`) via the modern middleware policy
                // gate (modern 2026-07-28 router catalogs are stateless/immutable
                // across requests; legacy stateful disable_tool is checked in Part B).
                // Verify `secret_tool` disappears from discovery AND direct
                // invocation is refused.
                secret_allowed.store(false, Ordering::Release);
                client.clear_final_result_cache();

                let CoreResult::Final(FinalCoreResult::ToolsList { result: after, .. }) =
                    client.list_tools(&cx, &cancel, None).await.unwrap()
                else {
                    panic!("expected final tools/list result after denial");
                };
                let names_after: Vec<String> =
                    after.payload.tools.iter().map(|t| t.name.clone()).collect();
                assert!(
                    !names_after.iter().any(|n| n == "secret_tool"),
                    "denied tool must disappear from discovery: {names_after:?}"
                );
                assert!(
                    names_after.iter().any(|n| n == "echo_tool"),
                    "unrelated tools must remain discoverable"
                );
                assert!(
                    client
                        .call_tool(&cx, &cancel, "secret_tool", json!({}))
                        .await
                        .is_err(),
                    "direct invocation of denied tool must be refused"
                );

                client.close(&cx).unwrap();
                serving.join(&cx).await.unwrap().unwrap();
                assert!(stopped.load(Ordering::Acquire));

                // --- Part B: Legacy 2024-11-05 initialize + discovery + denial ---
                #[cfg(feature = "legacy-2024-11-05")]
                {
                    let (mut peer, server_transport) = make_caller_channel_pair(1);
                    let legacy_stopped = Arc::new(AtomicBool::new(false));
                    let flag = Arc::clone(&legacy_stopped);
                    let legacy_server =
                        fastmcp_rust::auto::ServerBuilder::new("ucr16-auto", "1.0.0")
                            .tool(EchoTool)
                            .tool(SecretTool)
                            .tool(DenySecretCapability)
                            .on_shutdown(move || flag.store(true, Ordering::Release))
                            .build();
                    let mut legacy_serving = cx
                        .spawn(move |serve_cx| async move {
                            legacy_server
                                .serve_memory(&serve_cx, server_transport)
                                .await
                        })
                        .unwrap();

                    peer.send_async(
                        &cx,
                        &JsonRpcMessage::Request(JsonRpcRequest::new(
                            "initialize",
                            Some(json!({
                                "protocolVersion": fastmcp_rust::legacy_2024::PROTOCOL_VERSION,
                                "capabilities": {},
                                "clientInfo": {"name": "ucr16-legacy-peer", "version": "1.0.0"},
                            })),
                            1_i64,
                        )),
                    )
                    .await
                    .unwrap();
                    let JsonRpcMessage::Response(init_resp) = peer.recv_async(&cx).await.unwrap()
                    else {
                        panic!("expected initialize response");
                    };
                    assert!(init_resp.error.is_none());
                    assert_eq!(
                        init_resp.result.unwrap()["protocolVersion"],
                        fastmcp_rust::legacy_2024::PROTOCOL_VERSION
                    );

                    peer.send_async(
                        &cx,
                        &JsonRpcMessage::Request(JsonRpcRequest::notification(
                            "notifications/initialized",
                            None,
                        )),
                    )
                    .await
                    .unwrap();

                    // Deny secret_tool: legacy stateful disable_tool emits a
                    // `notifications/tools/list_changed` notification alongside the
                    // `tools/call` response. Assert both, then verify `secret_tool`
                    // disappears from `tools/list` and direct calls are refused.
                    peer.send_async(
                        &cx,
                        &JsonRpcMessage::Request(JsonRpcRequest::new(
                            "tools/call",
                            Some(json!({"name": "deny_secret_capability", "arguments": {}})),
                            2_i64,
                        )),
                    )
                    .await
                    .unwrap();
                    let mut saw_list_changed = false;
                    let deny_resp = loop {
                        match peer.recv_async(&cx).await.unwrap() {
                            JsonRpcMessage::Request(notif)
                                if notif.method == "notifications/tools/list_changed" =>
                            {
                                saw_list_changed = true;
                            }
                            JsonRpcMessage::Response(resp) => break resp,
                            other => panic!("unexpected message during legacy deny: {other:?}"),
                        }
                    };
                    assert!(deny_resp.error.is_none());
                    assert_eq!(deny_resp.id, Some(RequestId::Number(2)));
                    assert!(
                        saw_list_changed,
                        "legacy disable_tool must notify tools/list_changed"
                    );

                    peer.send_async(
                        &cx,
                        &JsonRpcMessage::Request(JsonRpcRequest::new(
                            "tools/list",
                            Some(json!({})),
                            3_i64,
                        )),
                    )
                    .await
                    .unwrap();
                    let JsonRpcMessage::Response(list_resp) = peer.recv_async(&cx).await.unwrap()
                    else {
                        panic!("expected tools/list response");
                    };
                    let list_result = list_resp.result.unwrap();
                    let listed: Vec<&str> = list_result["tools"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|t| t["name"].as_str())
                        .collect();
                    assert!(!listed.contains(&"secret_tool"));
                    assert!(listed.contains(&"echo_tool"));

                    // Direct invocation of disabled tool is refused in legacy mode too.
                    peer.send_async(
                        &cx,
                        &JsonRpcMessage::Request(JsonRpcRequest::new(
                            "tools/call",
                            Some(json!({"name": "secret_tool", "arguments": {}})),
                            4_i64,
                        )),
                    )
                    .await
                    .unwrap();
                    let JsonRpcMessage::Response(refused_resp) =
                        peer.recv_async(&cx).await.unwrap()
                    else {
                        panic!("expected tools/call error response");
                    };
                    assert!(
                        refused_resp.error.is_some(),
                        "direct legacy call to disabled secret_tool must be refused"
                    );

                    peer.close(&cx).unwrap();
                    legacy_serving.join(&cx).await.unwrap().unwrap();
                    assert!(legacy_stopped.load(Ordering::Acquire));
                }
            },
        ))
        .await
        .expect("lifecycle and capability denial test timed out");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn ucr16_server_and_client_modes_independently_testable() {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                // --- 1. Server mode standalone over raw caller channels ---
                {
                    let (to_server_tx, to_server_rx) = channel(2);
                    let (from_server_tx, mut from_server_rx) = channel(2);
                    let server_transport =
                        MemoryTransport::from_channels(from_server_tx, to_server_rx);
                    let stopped = Arc::new(AtomicBool::new(false));
                    let server = build_modern_test_server(
                        Arc::clone(&stopped),
                        Arc::new(AtomicBool::new(true)),
                    );
                    let mut serving = cx
                        .spawn(move |serve_cx| async move {
                            server.serve_memory(&serve_cx, server_transport).await
                        })
                        .unwrap();

                    let meta = json!({
                        FINAL_PROTOCOL_VERSION_META_KEY: modern::PROTOCOL_VERSION,
                        FINAL_CLIENT_CAPABILITIES_META_KEY: {},
                    });
                    let discover = ChannelFrame::encode(&JsonRpcMessage::Request(
                        JsonRpcRequest::new("server/discover", Some(json!({"_meta": meta})), 1_i64),
                    ))
                    .unwrap();
                    to_server_tx.send(&cx, discover).await.unwrap();
                    let reply = from_server_rx.recv(&cx).await.unwrap();
                    let JsonRpcMessage::Response(resp) = reply.decode().unwrap() else {
                        panic!("expected server/discover response");
                    };
                    assert!(resp.error.is_none());
                    assert_eq!(resp.id, Some(RequestId::Number(1)));

                    // Unknown method yields -32601 without tearing down the server.
                    let bad = ChannelFrame::encode(&JsonRpcMessage::Request(JsonRpcRequest::new(
                        "nerve/unknownMethod",
                        Some(json!({"_meta": meta})),
                        2_i64,
                    )))
                    .unwrap();
                    to_server_tx.send(&cx, bad).await.unwrap();
                    let bad_reply = from_server_rx.recv(&cx).await.unwrap();
                    let JsonRpcMessage::Response(bad_resp) = bad_reply.decode().unwrap() else {
                        panic!("expected error response");
                    };
                    assert_eq!(bad_resp.error.unwrap().code.as_i32(), Some(-32601));

                    drop(to_server_tx);
                    serving.join(&cx).await.unwrap().unwrap();
                    assert!(stopped.load(Ordering::Acquire));
                }

                // --- 2. Client mode standalone against scripted raw channel peer ---
                {
                    let (client_to_peer_tx, mut client_to_peer_rx) = channel(2);
                    let (peer_to_client_tx, peer_to_client_rx) = channel(2);
                    let client_transport =
                        MemoryTransport::from_channels(client_to_peer_tx, peer_to_client_rx);

                    let mut peer_task = cx
                        .spawn(move |peer_cx| async move {
                            // Answer server/discover.
                            let req = client_to_peer_rx.recv(&peer_cx).await.unwrap();
                            let JsonRpcMessage::Request(r) = req.decode().unwrap() else {
                                panic!("expected discover request");
                            };
                            assert_eq!(r.method, "server/discover");
                            let discover_ok = ChannelFrame::from_json_bytes(
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": r.id,
                                    "result": {
                                        "resultType": "complete",
                                        "supportedVersions": [modern::PROTOCOL_VERSION],
                                        "capabilities": {"tools": {}},
                                        "ttlMs": 0,
                                        "cacheScope": "private",
                                    }
                                })
                                .to_string()
                                .into_bytes(),
                            )
                            .unwrap();
                            peer_to_client_tx.send(&peer_cx, discover_ok).await.unwrap();

                            // Read tools/call, send one mismatched-ID frame, then the real reply.
                            let call_req = client_to_peer_rx.recv(&peer_cx).await.unwrap();
                            let JsonRpcMessage::Request(call_r) = call_req.decode().unwrap() else {
                                panic!("expected tools/call");
                            };
                            assert_eq!(call_r.method, "tools/call");
                            let mismatch = ChannelFrame::from_json_bytes(
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 9999,
                                    "result": {
                                        "resultType": "complete",
                                        "content": [{"type": "text", "text": "wrong-id"}],
                                        "isError": false,
                                    }
                                })
                                .to_string()
                                .into_bytes(),
                            )
                            .unwrap();
                            peer_to_client_tx.send(&peer_cx, mismatch).await.unwrap();

                            let matched = ChannelFrame::from_json_bytes(
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": call_r.id,
                                    "result": {
                                        "resultType": "complete",
                                        "content": [{"type": "text", "text": "scripted-ok"}],
                                        "isError": false,
                                    }
                                })
                                .to_string()
                                .into_bytes(),
                            )
                            .unwrap();
                            peer_to_client_tx.send(&peer_cx, matched).await.unwrap();

                            // Read next request, then abruptly disconnect to verify client error.
                            let _drop_req = client_to_peer_rx.recv(&peer_cx).await.unwrap();
                            drop(peer_to_client_tx);
                        })
                        .unwrap();

                    let mut client = modern::MemoryClient::connect(
                        &cx,
                        client_transport,
                        ClientInfo {
                            name: "ucr16-standalone-client".to_owned(),
                            version: "1.0.0".to_owned(),
                        },
                        ClientCapabilities::default(),
                    )
                    .await
                    .unwrap();

                    let cancel = McpRequestCancellation::new();
                    let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = client
                        .call_tool(&cx, &cancel, "any_tool", json!({}))
                        .await
                        .unwrap()
                    else {
                        panic!("expected scripted tools/call response");
                    };
                    assert_eq!(
                        serde_json::to_value(result.payload).unwrap()["content"][0]["text"],
                        "scripted-ok"
                    );

                    // Next call observes abrupt peer disconnect cleanly.
                    let err = client
                        .list_tools(&cx, &cancel, None)
                        .await
                        .expect_err("abrupt peer disconnect must fail in-flight client call");
                    assert_ne!(err.code, McpErrorCode::RequestCancelled);

                    client.close(&cx).unwrap();
                    peer_task.join(&cx).await.unwrap();
                }
            },
        ))
        .await
        .expect("independent server/client test timed out");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}
