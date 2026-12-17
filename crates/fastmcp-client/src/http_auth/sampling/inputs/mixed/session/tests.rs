use super::*;
use std::future::{Future, poll_fn};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::Poll;
use std::time::Duration;

use crate::http_auth::rpc::interaction::input_required;
use crate::http_auth::sampling::inputs::mixed::{
    CoreInputHostError, CoreInputHostFuture, CoreInputRequest,
};
use crate::http_auth::sampling::inputs::{SamplingInputError, SamplingInputLimits};
use crate::http_auth::sampling::parallel::{ParallelSamplingToolExecutor, ParallelSamplingTools};
use crate::http_auth::sampling::{
    SamplingHost, SamplingHostError, SamplingHostFuture, SamplingRunLimits,
};
use asupersync::time::{TimerDriverHandle, VirtualClock};
use fastmcp_protocol::common_types::SamplingContentBlock;
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::sampling::SamplingToolLoopLimits;
use fastmcp_protocol::{
    ClientCapabilities, FinalCreateMessageResult, FinalEmbeddedCreateMessageParams,
    FinalEmbeddedElicitationResult, FinalEmbeddedFormElicitationParams,
    FinalEmbeddedRootsListParams, FinalEmbeddedRootsListResult, FinalEmbeddedUrlElicitationParams,
    FinalRequestMeta,
};
use serde_json::{Value, json};

fn original() -> CoreRequest {
    let mut metadata =
        serde_json::to_value(FinalRequestMeta::new(ClientCapabilities::default())).unwrap();
    metadata[fastmcp_protocol::FINAL_CLIENT_CAPABILITIES_META_KEY] = json!({
        "roots":{},"sampling":{"tools":{}},"elicitation":{"form":{},"url":{}}
    });
    CoreRequest::decode(
        ProtocolEra::Modern2026,
        "tools/call",
        Some(&json!({
            "_meta":metadata,"name":"host-session","arguments":{"private":"never-format-this"}
        })),
    )
    .unwrap()
}
fn challenge(inputs: Value) -> InputRequiredResult {
    input_required(&original().decode_result(&json!({
        "resultType":"input_required","requestState":"server-owned","inputRequests":inputs
    }).to_string()).unwrap()).unwrap().clone()
}
fn roots() -> InputRequiredResult {
    challenge(json!({"root":{"method":"roots/list"}}))
}
// A sampling descriptor needs a nonempty conversation: `SamplingToolLoop::new`
// rejects `messages: []` as InvalidRequest, and admission checks every sibling.
fn conversation() -> Value {
    json!([{"role":"user","content":{"type":"text","text":"Summarize the result"}}])
}
fn sampling() -> InputRequiredResult {
    challenge(
        json!({"sample":{"method":"sampling/createMessage","params":{
            "messages":conversation(),"maxTokens":16,"tools":[{"name":"fixture","inputSchema":{"type":"object"}}]
        }}}),
    )
}
fn limits(models: usize, tools: usize, inputs: usize, reply_bytes: usize) -> CoreInputLimits {
    let run = SamplingRunLimits::new(
        SamplingToolLoopLimits::default(),
        Duration::from_secs(5),
        4096,
    )
    .unwrap();
    CoreInputLimits::new(
        SamplingInputLimits::new(run, inputs, models, tools, 8192, reply_bytes).unwrap(),
        8,
        8,
    )
    .unwrap()
}
fn run(f: impl std::ops::AsyncFnOnce(Cx)) {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap()
        .block_on(async { f(Cx::current().unwrap()).await });
}
#[derive(Default)]
struct Host {
    calls: Vec<&'static str>,
    models: usize,
    first_model_time: Option<(Arc<VirtualClock>, u64)>,
    revoke_on_model: Option<McpRequestCancellation>,
    revoke_on_tool: Option<McpRequestCancellation>,
    looping: bool,
    parallel: bool,
    starts: Arc<AtomicUsize>,
    root_count: usize,
    deny: bool,
    pending: bool,
    cancel: bool,
    drops: Arc<AtomicUsize>,
}
struct DropProbe(Arc<AtomicUsize>);
impl Drop for DropProbe {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
impl SamplingHost for Host {
    fn sample<'a>(
        &'a mut self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        _: &'a FinalEmbeddedCreateMessageParams,
    ) -> SamplingHostFuture<'a, FinalCreateMessageResult> {
        self.calls.push("model");
        let use_tool = self.looping && self.models.is_multiple_of(2);
        self.models += 1;
        if self.models == 1
            && let Some((clock, nanos)) = &self.first_model_time
        {
            clock.advance(*nanos);
        }
        let content = if use_tool && self.parallel {
            Value::Array(
                ["a", "b", "c"]
                    .map(|id| json!({"type":"tool_use","id":id,"name":"fixture","input":{}}))
                    .to_vec(),
            )
        } else if use_tool {
            json!({"type":"tool_use","id":"owned-use","name":"fixture","input":{}})
        } else {
            json!({"type":"text","text":"done"})
        };
        let result = serde_json::from_value(
            json!({"role":"assistant","model":"fixture","content":content,
            "stopReason":if use_tool {"toolUse"} else {"endTurn"}}),
        )
        .unwrap();
        Box::pin(async move {
            if let Some(owner) = &self.revoke_on_model {
                owner.cancel();
            }
            Ok(result)
        })
    }
    fn approve_tools<'a>(
        &'a mut self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        _: &'a [SamplingContentBlock],
    ) -> SamplingHostFuture<'a, ()> {
        self.calls.push("approve-tools");
        Box::pin(std::future::ready(Ok(())))
    }
    fn execute_tool<'a>(
        &'a mut self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        _: &'a SamplingContentBlock,
    ) -> SamplingHostFuture<'a, SamplingContentBlock> {
        self.calls.push("tool");
        Box::pin(std::future::ready(Ok(serde_json::from_value(
            json!({"type":"tool_result","toolUseId":"owned-use",
            "content":[{"type":"text","text":"result"}]}),
        )
        .unwrap())))
    }

    fn parallel_tools(&self) -> Option<ParallelSamplingTools<'_>> {
        self.parallel
            .then(|| ParallelSamplingTools::new(self, 2).unwrap())
    }
}
impl ParallelSamplingToolExecutor for Host {
    fn execute_tool<'a>(
        &'a self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        call: &'a SamplingContentBlock,
    ) -> SamplingHostFuture<'a, SamplingContentBlock> {
        assert_eq!(self.calls.last(), Some(&"approve-tools"));
        let SamplingContentBlock::ToolUse { id, .. } = call else {
            return Box::pin(std::future::ready(Err(SamplingHostError::Failed)));
        };
        self.starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let _probe = DropProbe(self.drops.clone());
            if let Some(owner) = &self.revoke_on_tool {
                owner.cancel();
            }
            if self.pending {
                std::future::pending::<()>().await;
            }
            Ok(serde_json::from_value(json!({
                "type":"tool_result","toolUseId":id,"content":[]
            }))
            .unwrap())
        })
    }
}
impl CoreInputHost for Host {
    fn approve_inputs<'a>(
        &'a mut self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        _: &'a [CoreInputRequest],
    ) -> CoreInputHostFuture<'a, ()> {
        self.calls.push("approve-inputs");
        Box::pin(std::future::ready(if self.deny {
            Err(CoreInputHostError::Denied)
        } else {
            Ok(())
        }))
    }
    fn roots<'a>(
        &'a mut self,
        _: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        _: &'a FinalEmbeddedRootsListParams,
    ) -> CoreInputHostFuture<'a, FinalEmbeddedRootsListResult> {
        self.calls.push("roots");
        if self.cancel {
            cancellation.cancel();
        }
        let count = self.root_count;
        let pending = self.pending;
        let drops = self.drops.clone();
        Box::pin(async move {
            let _probe = DropProbe(drops);
            if pending {
                std::future::pending::<()>().await;
            }
            Ok(serde_json::from_value(json!({"roots":(0..count).map(|_| json!({"uri":"file:///fixture"})).collect::<Vec<_>>()})).unwrap())
        })
    }
    fn form<'a>(
        &'a mut self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        _: &'a FinalEmbeddedFormElicitationParams,
    ) -> CoreInputHostFuture<'a, FinalEmbeddedElicitationResult> {
        self.calls.push("form");
        Box::pin(std::future::ready(Ok(serde_json::from_value(
            json!({"action":"accept","content":{"value":2}}),
        )
        .unwrap())))
    }
    fn url<'a>(
        &'a mut self,
        _: &'a Cx,
        _: &'a McpRequestCancellation,
        _: &'a FinalEmbeddedUrlElicitationParams,
    ) -> CoreInputHostFuture<'a, FinalEmbeddedElicitationResult> {
        panic!("unselected URL must not execute")
    }
}

#[test]
fn session_model_budget_is_not_reset_for_a_successor_challenge() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(1, 0, 8, 4096),
            8,
        )
        .unwrap();
        let mut host = Host::default();
        session
            .resolve(&cx, sampling(), RequestId::Number(1), &mut host)
            .await
            .unwrap();
        let before = host.calls.clone();
        assert_eq!(
            session
                .resolve(&cx, sampling(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                SamplingInputError::ModelRoundLimit
            )))
        );
        assert_eq!(
            host.calls, before,
            "no second approval/model call fits the remaining global budget"
        );
        assert_eq!(session.usage().model_rounds, 1);
        assert!(session.is_closed());
    });
}

#[test]
fn session_requested_tokens_survive_successors_and_exclude_omissions() {
    run(async |cx| {
        let mixed = challenge(json!({
            "root":{"method":"roots/list"},
            "omit":{"method":"sampling/createMessage","params":{
                "messages":conversation(),"maxTokens":1000
            }}
        }));
        for maximum in [0, 31, 32] {
            let mut policy = limits(4, 2, 4, 4096);
            policy.sampling.run = policy.sampling.run.with_max_requested_tokens(maximum);
            let mut session =
                CoreInputSession::new(&cx, &McpRequestCancellation::new(), original(), policy, 3)
                    .unwrap();
            let mut host = Host::default();
            let reply = session
                .resolve_selected(
                    &cx,
                    mixed.clone(),
                    RequestId::Number(1),
                    &["root"],
                    &mut host,
                )
                .await
                .unwrap();
            assert_eq!(reply.input_responses.unwrap().len(), 1);
            assert_eq!(host.calls, ["approve-inputs", "roots"]);
            assert_eq!(session.usage().requested_tokens, 0);
            for id in [2, 3] {
                let before = session.usage();
                let calls = host.calls.clone();
                let result = session
                    .resolve(&cx, sampling(), RequestId::Number(id), &mut host)
                    .await;
                if maximum < before.requested_tokens + 16 {
                    assert_eq!(
                        result.err(),
                        Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                            SamplingInputError::Run(SamplingRunError::RequestedTokenLimit)
                        )))
                    );
                    assert_eq!(host.calls, calls);
                    assert_eq!(session.usage().requested_tokens, before.requested_tokens);
                    assert_eq!(session.usage().selected_inputs, before.selected_inputs);
                    assert!(session.is_closed());
                    break;
                }
                assert_eq!(result.unwrap().input_responses.unwrap().len(), 1);
                assert_eq!(&host.calls[calls.len()..], ["approve-inputs", "model"]);
                assert_eq!(
                    session.usage().requested_tokens,
                    before.requested_tokens + 16
                );
            }
            assert_eq!(session.usage().requested_tokens, maximum / 16 * 16);
        }
    });
}

#[test]
fn session_reserves_model_rounds_only_for_selected_sampling_inputs() {
    run(async |cx| {
        let descriptor = json!({"method":"sampling/createMessage","params":{
            "messages":conversation(),"maxTokens":16,
            "tools":[{"name":"fixture","inputSchema":{"type":"object"}}]
        }});
        let input = challenge(json!({"a":descriptor,"b":descriptor}));
        for keys in [&["a"][..], &["a", "b"][..]] {
            let mut session = CoreInputSession::new(
                &cx,
                &McpRequestCancellation::new(),
                original(),
                limits(2, 1, 2, 4096),
                1,
            )
            .unwrap();
            let mut host = Host {
                looping: true,
                ..Host::default()
            };
            let result = session
                .resolve_selected(&cx, input.clone(), RequestId::Number(1), keys, &mut host)
                .await;
            if keys.len() == 1 {
                let answers = result.unwrap().input_responses.unwrap();
                assert_eq!(answers.len(), 1);
                assert!(answers.get("a").is_some());
                assert_eq!(
                    host.calls,
                    ["approve-inputs", "model", "approve-tools", "tool", "model"]
                );
                assert_eq!(session.usage().model_rounds, 2);
                assert_eq!(session.usage().tool_calls, 1);
            } else {
                assert_eq!(
                    result.err(),
                    Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                        SamplingInputError::ModelRoundLimit
                    )))
                );
                assert_eq!(host.calls, ["approve-inputs", "model"]);
                assert_eq!(session.usage().model_rounds, 1);
                assert_eq!(session.usage().tool_calls, 0);
                assert!(session.is_closed());
            }
        }
    });
}

#[test]
fn required_sampling_uses_only_selected_and_unspent_session_capacity() {
    run(async |cx| {
        let optional = json!({"method":"sampling/createMessage","params":{
            "messages":conversation(),"maxTokens":16,
            "tools":[{"name":"fixture","inputSchema":{"type":"object"}}]
        }});
        let mut required = optional.clone();
        required["params"]["toolChoice"] = json!({"mode":"required"});
        let input = challenge(json!({"optional":optional,"required":required}));
        for (models, tools, error) in [
            (4, 2, None),
            (3, 2, Some(SamplingInputError::ModelRoundLimit)),
            (4, 1, Some(SamplingInputError::ToolCallLimit)),
        ] {
            let mut session = CoreInputSession::new(
                &cx,
                &McpRequestCancellation::new(),
                original(),
                limits(models, tools, 2, 4096),
                2,
            )
            .unwrap();
            let mut host = Host {
                looping: true,
                ..Host::default()
            };
            // The omitted required key consumes no reservation on this round.
            let first = session
                .resolve_selected(
                    &cx,
                    input.clone(),
                    RequestId::Number(1),
                    &["optional"],
                    &mut host,
                )
                .await
                .unwrap();
            assert_eq!(first.input_responses.unwrap().len(), 1);
            let before = session.usage();
            assert_eq!(before.selected_inputs, 1);
            assert_eq!(before.model_rounds, 2);
            assert_eq!(before.tool_calls, 1);
            host.calls.clear();
            let result = session
                .resolve_selected(
                    &cx,
                    input.clone(),
                    RequestId::Number(2),
                    &["required"],
                    &mut host,
                )
                .await;
            if let Some(error) = error {
                assert_eq!(
                    result.err(),
                    Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                        error
                    )))
                );
                assert!(host.calls.is_empty());
                let after = session.usage();
                assert_eq!(after.selected_inputs, before.selected_inputs);
                assert_eq!(after.model_rounds, before.model_rounds);
                assert_eq!(after.tool_calls, before.tool_calls);
                assert_eq!(after.tool_result_bytes, before.tool_result_bytes);
                assert!(session.is_closed());
            } else {
                let answers = result.unwrap().input_responses.unwrap();
                assert_eq!(answers.len(), 1);
                assert!(answers.get("required").is_some());
                assert_eq!(
                    host.calls,
                    ["approve-inputs", "model", "approve-tools", "tool", "model"]
                );
                assert_eq!(session.usage().model_rounds, 4);
                assert_eq!(session.usage().tool_calls, 2);
            }
        }
    });
}

#[test]
fn session_parallel_tools_obey_approval_and_cumulative_limits() {
    run(async |cx| {
        let bytes = 3 * br#"{"type":"tool_result","toolUseId":"a","content":[]}"#.len();
        for (tools, capacity, refusal) in [
            (6, 2 * bytes, None),
            (5, 2 * bytes, Some(SamplingInputError::ToolCallLimit)),
            (
                6,
                2 * bytes - 1,
                Some(SamplingInputError::ToolResultByteLimit),
            ),
        ] {
            let mut policy = limits(4, tools, 2, 4096);
            policy.sampling.run.tool_result_bytes = capacity;
            let mut session =
                CoreInputSession::new(&cx, &McpRequestCancellation::new(), original(), policy, 2)
                    .unwrap();
            let mut host = Host {
                looping: true,
                parallel: true,
                ..Host::default()
            };
            session
                .resolve(&cx, sampling(), RequestId::Number(1), &mut host)
                .await
                .unwrap();
            assert_eq!(session.usage().tool_calls, 3);
            assert_eq!(session.usage().tool_result_bytes, bytes);
            assert_eq!(host.starts.load(Ordering::SeqCst), 3);
            host.calls.clear();
            let second = session
                .resolve(&cx, sampling(), RequestId::Number(2), &mut host)
                .await;
            if let Some(error) = refusal {
                assert_eq!(
                    second.err(),
                    Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                        error
                    )))
                );
                assert_eq!(host.calls, ["approve-inputs", "model"]);
                assert_eq!(session.usage().tool_calls, 3);
                assert_eq!(session.usage().tool_result_bytes, bytes);
                assert!(session.is_closed());
            } else {
                assert_eq!(second.unwrap().input_responses.unwrap().len(), 1);
                assert_eq!(
                    host.calls,
                    ["approve-inputs", "model", "approve-tools", "model"]
                );
                assert_eq!(session.usage().tool_calls, 6);
                assert_eq!(session.usage().tool_result_bytes, 2 * bytes);
            }
            assert_eq!(
                host.starts.load(Ordering::SeqCst),
                session.usage().tool_calls
            );
        }
    });
}

#[test]
fn abandoned_parallel_batch_counts_only_started_callbacks() {
    run(async |cx| {
        for cancel in [false, true] {
            let cancellation = McpRequestCancellation::new();
            let mut session =
                CoreInputSession::new(&cx, &cancellation, original(), limits(2, 3, 1, 4096), 1)
                    .unwrap();
            let mut host = Host {
                looping: true,
                parallel: true,
                pending: true,
                ..Host::default()
            };
            let starts = host.starts.clone();
            let mut future =
                Box::pin(session.resolve(&cx, sampling(), RequestId::Number(1), &mut host));
            for _ in 0..8 {
                poll_fn(|cx| {
                    assert!(future.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                if starts.load(Ordering::SeqCst) == 2 {
                    break;
                }
            }
            assert_eq!(starts.load(Ordering::SeqCst), 2);
            if cancel {
                cancellation.cancel();
                assert_eq!(
                    future.await.err(),
                    Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                        SamplingInputError::Run(SamplingRunError::Cancelled)
                    )))
                );
            } else {
                drop(future);
            }
            assert_eq!(session.usage().tool_calls, 2);
            assert_eq!(session.usage().requested_tokens, 16);
            assert_eq!(session.usage().tool_result_bytes, 0);
            assert_eq!(host.drops.load(Ordering::SeqCst), 2);
            assert_eq!(starts.load(Ordering::SeqCst), 2);
            assert!(session.is_closed());
        }
    });
}

#[test]
fn session_tool_budget_stops_the_next_batch_before_tool_approval_or_effect() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(4, 1, 8, 4096),
            8,
        )
        .unwrap();
        let mut host = Host {
            looping: true,
            ..Host::default()
        };
        session
            .resolve(&cx, sampling(), RequestId::Number(1), &mut host)
            .await
            .unwrap();
        assert_eq!(session.usage().model_rounds, 2);
        assert_eq!(session.usage().tool_calls, 1);
        assert_eq!(
            session
                .resolve(&cx, sampling(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                SamplingInputError::ToolCallLimit
            )))
        );
        assert_eq!(host.calls.iter().filter(|call| **call == "tool").count(), 1);
        assert_eq!(
            host.calls
                .iter()
                .filter(|call| **call == "approve-tools")
                .count(),
            1
        );
        assert_eq!(session.usage().model_rounds, 3);
    });
}

#[test]
fn session_selection_preserves_omitted_budget_for_later_rounds() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(1, 0, 2, 4096),
            2,
        )
        .unwrap();
        let mut host = Host::default();
        let mixed = challenge(
            json!({"root":{"method":"roots/list"},"sample":{"method":"sampling/createMessage","params":{"messages":conversation(),"maxTokens":16}}}),
        );
        let reply = session
            .resolve_selected(&cx, mixed, RequestId::Number(1), &["root"], &mut host)
            .await
            .unwrap();
        assert_eq!(reply.input_responses.unwrap().len(), 1);
        assert_eq!(session.usage().selected_inputs, 1);
        assert_eq!(session.usage().model_rounds, 0);
        session
            .resolve(&cx, sampling(), RequestId::Number(2), &mut host)
            .await
            .unwrap();
        assert_eq!(session.usage().selected_inputs, 2);
        assert_eq!(session.usage().model_rounds, 1);
        assert_eq!(
            host.calls,
            ["approve-inputs", "roots", "approve-inputs", "model"]
        );
    });
}

#[test]
fn session_selected_input_count_is_charged_before_a_later_host_batch() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(0, 0, 1, 4096),
            2,
        )
        .unwrap();
        let mut host = Host::default();
        session
            .resolve(&cx, roots(), RequestId::Number(1), &mut host)
            .await
            .unwrap();
        assert_eq!(
            session
                .resolve(&cx, roots(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::InputLimit))
        );
        assert_eq!(host.calls, ["approve-inputs", "roots"]);
        assert_eq!(session.usage().selected_inputs, 1);
    });
}

#[test]
fn session_rejects_an_impossible_successor_before_approval() {
    run(async |cx| {
        let answer = br#"{"root":{"roots":[]}}"#;
        let exact = 2 * answer.len();
        for capacity in [exact, exact - 1] {
            let mut session = CoreInputSession::new(
                &cx,
                &McpRequestCancellation::new(),
                original(),
                limits(0, 0, 2, capacity),
                2,
            )
            .unwrap();
            let mut host = Host::default();
            let first = session
                .resolve(&cx, roots(), RequestId::Number(1), &mut host)
                .await
                .unwrap();
            let first = serde_json::to_vec(&first.input_responses.unwrap()).unwrap();
            assert_eq!(first.as_slice(), answer);
            assert_eq!(session.usage().reply_bytes, answer.len());
            host.calls.clear();
            let second = session
                .resolve(&cx, roots(), RequestId::Number(2), &mut host)
                .await;
            if capacity == exact {
                let responses = second.unwrap().input_responses.unwrap();
                let second = serde_json::to_vec(&responses).unwrap();
                assert_eq!(second.as_slice(), answer);
                assert_eq!(host.calls, ["approve-inputs", "roots"]);
                assert_eq!(session.usage().reply_bytes, exact);
            } else {
                assert_eq!(
                    second.err(),
                    Some(CoreInputSessionError::Input(CoreInputError::ReplyByteLimit))
                );
                assert!(host.calls.is_empty());
                assert_eq!(session.usage().reply_bytes, answer.len());
                assert!(session.is_closed());
            }
        }
    });
}

#[test]
fn session_cumulative_reply_bound_accounts_for_present_empty_maps() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(0, 0, 0, 3),
            4,
        )
        .unwrap();
        let mut host = Host::default();
        session
            .resolve(&cx, challenge(json!({})), RequestId::Number(1), &mut host)
            .await
            .unwrap();
        assert_eq!(session.usage().reply_bytes, 2);
        assert_eq!(
            session
                .resolve(&cx, challenge(json!({})), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::ReplyByteLimit))
        );
        assert!(host.calls.is_empty());
    });
}

#[test]
fn session_cumulative_descriptor_bytes_include_omitted_siblings() {
    run(async |cx| {
        let mut policy = limits(1, 0, 8, 4096);
        let batch = challenge(
            json!({"root":{"method":"roots/list"},"sample":{"method":"sampling/createMessage","params":{"messages":conversation(),"maxTokens":16}}}),
        );
        let size = input_size(&batch, 8192).unwrap();
        policy.sampling.input_bytes = size;
        let mut session =
            CoreInputSession::new(&cx, &McpRequestCancellation::new(), original(), policy, 4)
                .unwrap();
        let mut host = Host::default();
        session
            .resolve_selected(&cx, batch, RequestId::Number(1), &["root"], &mut host)
            .await
            .unwrap();
        assert_eq!(session.usage().input_bytes, size);
        assert_eq!(session.usage().model_rounds, 0);
        assert_eq!(
            session
                .resolve(&cx, sampling(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::InputByteLimit))
        );
        assert_eq!(host.calls, ["approve-inputs", "roots"]);
    });
}

#[test]
fn session_roots_and_form_fields_cannot_reset_across_rounds() {
    run(async |cx| {
        for form in [false, true] {
            let mut policy = limits(0, 0, 8, 4096);
            policy.roots = 1;
            policy.form_fields = 1;
            let batch = if form {
                challenge(json!({"form":{"method":"elicitation/create","params":{
                    "mode":"form","message":"Value","requestedSchema":{"type":"object","properties":{"value":{"type":"integer"}},"required":["value"]}
                }}}))
            } else {
                roots()
            };
            let mut session =
                CoreInputSession::new(&cx, &McpRequestCancellation::new(), original(), policy, 4)
                    .unwrap();
            let mut host = Host {
                root_count: 1,
                ..Host::default()
            };
            session
                .resolve(&cx, batch.clone(), RequestId::Number(1), &mut host)
                .await
                .unwrap();
            assert_eq!(
                session
                    .resolve(&cx, batch, RequestId::Number(2), &mut host)
                    .await
                    .err(),
                Some(CoreInputSessionError::Input(if form {
                    CoreInputError::FormFieldLimit
                } else {
                    CoreInputError::RootLimit
                }))
            );
            assert!(session.is_closed());
        }
    });
}

#[test]
fn session_failed_host_cannot_be_reentered_and_diagnostics_are_redacted() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(1, 0, 8, 4096),
            8,
        )
        .unwrap();
        let mut host = Host {
            deny: true,
            ..Host::default()
        };
        assert!(
            session
                .resolve(&cx, roots(), RequestId::Number(1), &mut host)
                .await
                .is_err()
        );
        host.deny = false;
        assert_eq!(
            session
                .resolve(&cx, roots(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Closed)
        );
        assert_eq!(host.calls, ["approve-inputs"]);
        assert_eq!(session.usage().selected_inputs, 1);
        assert!(!format!("{session:?}").contains("never-format-this"));
    });
}

#[test]
fn session_abandoned_resolution_drops_pending_host_and_retires_the_owner() {
    run(async |cx| {
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(0, 0, 8, 4096),
            8,
        )
        .unwrap();
        let mut host = Host {
            pending: true,
            ..Host::default()
        };
        let drops = host.drops.clone();
        let mut future = Box::pin(session.resolve(&cx, roots(), RequestId::Number(1), &mut host));
        // The resolver yields cooperatively before invoking the roots host.
        for _ in 0..3 {
            poll_fn(|cx| {
                assert!(future.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        drop(future);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            session
                .resolve(&cx, roots(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Closed)
        );
        assert_eq!(host.calls, ["approve-inputs", "roots"]);
    });
}

#[test]
fn session_cancellation_discards_a_ready_host_answer() {
    run(async |cx| {
        let cancellation = McpRequestCancellation::new();
        let mut session =
            CoreInputSession::new(&cx, &cancellation, original(), limits(0, 0, 8, 4096), 8)
                .unwrap();
        let mut host = Host {
            cancel: true,
            ..Host::default()
        };
        assert_eq!(
            session
                .resolve(&cx, roots(), RequestId::Number(1), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                SamplingInputError::Run(SamplingRunError::Cancelled)
            )))
        );
        assert_eq!(session.usage().reply_bytes, 0);
        assert!(session.is_closed());
    });
}

#[test]
fn revoked_owner_stops_approval_after_a_ready_model() {
    use execution::{CoreInputExecutionError, CoreInputSelection, resolve_host};

    run(async |cx| {
        for selection in [
            CoreInputSelection::All,
            CoreInputSelection::Keys(vec!["sample".to_owned()]),
        ] {
            for revoke in [false, true] {
                let cancel = McpRequestCancellation::new();
                let owner = McpRequestCancellation::new();
                let mut session =
                    CoreInputSession::new(&cx, &cancel, original(), limits(2, 1, 1, 4096), 2)
                        .unwrap();
                let mut host = Host {
                    looping: true,
                    revoke_on_model: revoke.then(|| owner.clone()),
                    ..Host::default()
                };
                let result = resolve_host(
                    &cx,
                    &owner,
                    &mut session,
                    sampling(),
                    RequestId::Number(1),
                    &selection,
                    &mut host,
                )
                .await;
                if revoke {
                    assert!(matches!(result, Err(CoreInputExecutionError::OwnerClosed)));
                    assert_eq!(host.calls, ["approve-inputs", "model"]);
                    assert_eq!(session.usage().requested_tokens, 16);
                    assert_eq!(session.usage().model_rounds, 1);
                    assert_eq!(session.usage().tool_calls, 0);
                    assert_eq!(session.usage().reply_bytes, 0);
                    assert!(session.is_closed());
                    assert_eq!(
                        session
                            .resolve(&cx, sampling(), RequestId::Number(2), &mut host)
                            .await
                            .err(),
                        Some(CoreInputSessionError::Closed)
                    );
                    assert_eq!(host.calls, ["approve-inputs", "model"]);
                } else {
                    assert_eq!(result.unwrap().input_responses.unwrap().len(), 1);
                    assert_eq!(
                        host.calls,
                        ["approve-inputs", "model", "approve-tools", "tool", "model"]
                    );
                    assert_eq!(session.usage().requested_tokens, 32);
                    assert_eq!(session.usage().tool_calls, 1);
                }
                assert!(!cancel.is_cancel_requested());
            }
        }
    });
}

#[test]
fn revoked_owner_stops_parallel_siblings_in_the_same_poll() {
    use execution::{CoreInputExecutionError, CoreInputSelection, resolve_host};

    run(async |cx| {
        for revoke in [false, true] {
            let cancel = McpRequestCancellation::new();
            let owner = McpRequestCancellation::new();
            let mut session =
                CoreInputSession::new(&cx, &cancel, original(), limits(2, 3, 1, 4096), 1).unwrap();
            let mut host = Host {
                looping: true,
                parallel: true,
                revoke_on_tool: revoke.then(|| owner.clone()),
                ..Host::default()
            };
            let result = resolve_host(
                &cx,
                &owner,
                &mut session,
                sampling(),
                RequestId::Number(1),
                &CoreInputSelection::All,
                &mut host,
            )
            .await;
            if revoke {
                assert!(matches!(result, Err(CoreInputExecutionError::OwnerClosed)));
                assert_eq!(host.calls, ["approve-inputs", "model", "approve-tools"]);
                assert_eq!(host.starts.load(Ordering::SeqCst), 1);
                assert_eq!(session.usage().tool_calls, 1);
                assert_eq!(session.usage().tool_result_bytes, 0);
                assert!(session.is_closed());
            } else {
                assert_eq!(result.unwrap().input_responses.unwrap().len(), 1);
                assert_eq!(host.starts.load(Ordering::SeqCst), 3);
                assert_eq!(session.usage().tool_calls, 3);
            }
            assert_eq!(
                host.drops.load(Ordering::SeqCst),
                session.usage().tool_calls
            );
            assert!(!cancel.is_cancel_requested());
        }
    });
}

#[test]
fn session_deadline_stops_tool_approval_in_the_same_poll() {
    for elapsed in [1_999_999, 2_000_000] {
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .with_timer_driver(timer.clone())
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        runtime.block_on(async {
            let mut session = CoreInputSession::new(
                &cx,
                &McpRequestCancellation::new(),
                original(),
                limits(2, 1, 1, 4096),
                1,
            )
            .unwrap();
            session.constrain_deadline(Time::from_nanos(5_000_000));
            clock.advance(3_000_000);
            let mut host = Host {
                looping: true,
                first_model_time: Some((clock.clone(), elapsed)),
                ..Host::default()
            };
            let result = session
                .resolve(&cx, sampling(), RequestId::Number(1), &mut host)
                .await;
            if elapsed == 2_000_000 {
                assert_eq!(
                    result.err(),
                    Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                        SamplingInputError::Run(SamplingRunError::TimedOut)
                    )))
                );
                assert_eq!(host.calls, ["approve-inputs", "model"]);
                assert_eq!(session.usage().tool_calls, 0);
                assert!(session.is_closed());
            } else {
                assert_eq!(result.unwrap().input_responses.unwrap().len(), 1);
                assert_eq!(
                    host.calls,
                    ["approve-inputs", "model", "approve-tools", "tool", "model"]
                );
                assert_eq!(session.usage().tool_calls, 1);
            }
        });
        assert_eq!(timer.pending_count(), 0);
        drop(cx);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}

#[test]
fn session_deadline_includes_caller_pauses_and_does_not_restart_on_resolve() {
    run(async |cx| {
        let mut policy = limits(0, 0, 8, 4096);
        policy.sampling.run.timeout = Duration::from_millis(10);
        let mut session =
            CoreInputSession::new(&cx, &McpRequestCancellation::new(), original(), policy, 8)
                .unwrap();
        let mut host = Host::default();
        asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
        assert_eq!(
            session
                .resolve(&cx, roots(), RequestId::Number(1), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::Input(CoreInputError::Sampling(
                SamplingInputError::Run(SamplingRunError::TimedOut)
            )))
        );
        assert!(host.calls.is_empty());
    });
}

#[test]
fn session_request_ids_and_resolution_limits_bound_state_only_rounds() {
    run(async |cx| {
        let batch = input_required(
            &original()
                .decode_result(r#"{"resultType":"input_required","requestState":"opaque"}"#)
                .unwrap(),
        )
        .unwrap()
        .clone();
        let mut host = Host::default();
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(0, 0, 0, 4096),
            1,
        )
        .unwrap();
        let reply = session
            .resolve(&cx, batch.clone(), RequestId::Number(1), &mut host)
            .await
            .unwrap();
        assert!(reply.input_responses.is_none());
        assert_eq!(
            session
                .resolve(&cx, batch.clone(), RequestId::Number(2), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::ResolutionLimit)
        );
        let mut session = CoreInputSession::new(
            &cx,
            &McpRequestCancellation::new(),
            original(),
            limits(0, 0, 0, 4096),
            8,
        )
        .unwrap();
        session
            .resolve(&cx, batch.clone(), RequestId::Number(1), &mut host)
            .await
            .unwrap();
        assert_eq!(
            session
                .resolve(&cx, batch, serde_json::from_str("1e0").unwrap(), &mut host)
                .await
                .err(),
            Some(CoreInputSessionError::RepeatedRequestId)
        );
        assert!(host.calls.is_empty());
    });
}
