//! Caller-owned MRTR interaction over the existing bounded memory executor.
//!
//! Installed handlers are frozen before discovery and advertise only their
//! modern capability leaves. The shared MRTR driver admits the entire input
//! batch before host effects and keeps every callback and continuation inside
//! the original cancellation domain and absolute deadline. Low-level core
//! execution and ordinary explicit Tasks calls remain single-request
//! operations; the dedicated Tasks MRTR entrypoints retain their original
//! Tasks negotiation through the same bounded continuation driver.

use std::collections::HashMap;
use std::time::Instant;

use asupersync::Cx;
use fastmcp_core::{McpError, McpRequestCancellation, McpResult};
use fastmcp_protocol::{CoreResult, FINAL_CLIENT_CAPABILITIES_META_KEY, InputRequiredResult};
use serde_json::Value;

use super::{MemoryClient, MemoryClientBuilder, MemoryRequestEvent, SubmissionAttempt, checkpoint};
use crate::execution::{MrtrDriver, MrtrDriverLimits};
use crate::{
    FinalCachePolicy, MAX_MRTR_CONTINUATION_ROUNDS, MAX_MRTR_TOTAL_INPUT_RESPONSES,
    MrtrInputResponses, MrtrResponderFuture, OperationMrtrResponder, ReverseRequestHandlers,
    SyncMrtrResponderFn, check_mrtr_operation, guard_mrtr_operation, mrtr_input_required_for_method,
    mrtr_operation_deadline, mrtr_retry_parameters,
};

#[cfg(feature = "tasks")]
fn is_task_receipt(result: &CoreResult) -> bool {
    matches!(
        result,
        CoreResult::Final(fastmcp_protocol::FinalCoreResult::ToolsCallTask { .. })
    )
}

#[cfg(not(feature = "tasks"))]
fn is_task_receipt(_result: &CoreResult) -> bool {
    false
}

impl MemoryClientBuilder {
    /// Installs modern sampling, roots, and elicitation handlers before discovery.
    ///
    /// The installed modern handlers contribute their capabilities once, when
    /// connecting. Explicit capability settings still restrict optional leaves
    /// such as sampling tools or an elicitation mode. Legacy callbacks do not
    /// advertise or execute on this modern-only connection.
    ///
    /// `call_tool`, `read_resource`, and `get_prompt` may then follow admitted
    /// input-required results. A complete batch must be supported before any
    /// handler runs. `request_core`, owned executions, and the single-request
    /// Tasks API continue to return each result directly. The Tasks-specific
    /// `call_tool_final_outcome_with_handlers` opts into this handler set explicitly.
    #[must_use]
    pub fn reverse_request_handlers(mut self, handlers: ReverseRequestHandlers) -> Self {
        self.reverse_request_handlers = handlers;
        self
    }
}

impl MemoryClient {
    /// Calls a tool with a responder selected for this operation alone.
    ///
    /// Unlike [`Self::call_tool`], this uses only `respond`, never the connection's
    /// installed reverse handlers. Advertise the capabilities the responder can
    /// fulfill with [`MemoryClientBuilder::capabilities`] before connecting;
    /// supplying a callback does not add capabilities to an existing connection.
    /// Every embedded input request and the cumulative response budget are
    /// admitted before the callback runs. It must return one response for every
    /// requested key and may return an empty map for a state-only continuation.
    ///
    /// The synchronous callback must return promptly. Cancellation and the
    /// earlier of `deadline` and the client's absolute timeout are checked
    /// before and after it runs, so a late response cannot authorize another
    /// request. Each continuation receives a fresh ID and retains the original
    /// method, arguments, and capabilities. Failed requests are never retried;
    /// Tasks are not negotiated. The complete typed result retains metadata and
    /// open fields. Use [`Self::execute_core`] to drive a single request manually.
    pub async fn call_tool_with_mrtr_retry<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: Value,
        respond: F,
    ) -> McpResult<CoreResult>
    where
        F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
    {
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            "tools/call",
            serde_json::json!({"name": name, "arguments": arguments}),
            OperationMrtrResponder::<F>::Caller(respond),
            false,
        )
        .await
    }

    /// Calls a tool with a caller-owned asynchronous input responder.
    ///
    /// This has the capability, complete-map, and continuation contract of
    /// [`Self::call_tool_with_mrtr_retry`]. The responder receives this operation's
    /// caller context and may await without a blocking worker or private runtime.
    /// Its future remains owned by this operation: cancellation, deadline expiry,
    /// or dropping the call drops pending responder work before another request
    /// can be published. Installed reverse handlers are not invoked.
    pub async fn call_tool_with_async_mrtr_retry<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: Value,
        respond: F,
    ) -> McpResult<CoreResult>
    where
        F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
    {
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            "tools/call",
            serde_json::json!({"name": name, "arguments": arguments}),
            OperationMrtrResponder::<SyncMrtrResponderFn, F>::Async(respond),
            false,
        )
        .await
    }

    /// Reads a resource with a responder selected for this operation alone.
    ///
    /// This has the same capability, cancellation, deadline, and complete-map
    /// response contract as [`Self::call_tool_with_mrtr_retry`]. The original URI
    /// remains bound across every round. Complete first-round results honor the
    /// connection's cache policy; input-required results and all continuations
    /// remain uncached. Installed reverse handlers are not invoked.
    pub async fn read_resource_with_mrtr_retry<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        uri: &str,
        respond: F,
    ) -> McpResult<CoreResult>
    where
        F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
    {
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            "resources/read",
            serde_json::json!({"uri": uri}),
            OperationMrtrResponder::<F>::Caller(respond),
            false,
        )
        .await
    }

    /// Reads a resource with a caller-owned asynchronous input responder.
    ///
    /// The original URI, caller context, cancellation domain, and absolute
    /// deadline remain bound across every round. Only a complete first-round
    /// result may fill the resource cache; input-required results and all
    /// continuations remain uncached. Pending responder work obeys
    /// [`Self::call_tool_with_async_mrtr_retry`]'s cancellation contract.
    pub async fn read_resource_with_async_mrtr_retry<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        uri: &str,
        respond: F,
    ) -> McpResult<CoreResult>
    where
        F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
    {
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            "resources/read",
            serde_json::json!({"uri": uri}),
            OperationMrtrResponder::<SyncMrtrResponderFn, F>::Async(respond),
            false,
        )
        .await
    }

    /// Gets a prompt with a responder selected for this operation alone.
    ///
    /// This has the same capability, cancellation, deadline, and complete-map
    /// response contract as [`Self::call_tool_with_mrtr_retry`]. The original name
    /// and arguments remain unchanged; only the latest response map and opaque
    /// request state are added to each fresh request. Installed reverse handlers
    /// are not invoked, and a rejected response never sends a continuation.
    pub async fn get_prompt_with_mrtr_retry<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: HashMap<String, String>,
        respond: F,
    ) -> McpResult<CoreResult>
    where
        F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
    {
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            "prompts/get",
            serde_json::json!({"name": name, "arguments": arguments}),
            OperationMrtrResponder::<F>::Caller(respond),
            false,
        )
        .await
    }

    /// Gets a prompt with a caller-owned asynchronous input responder.
    ///
    /// The original name and arguments remain unchanged. The responder may
    /// borrow its caller context and input result while awaiting, subject to
    /// [`Self::call_tool_with_async_mrtr_retry`]'s cancellation and deadline
    /// bounds. Its complete response map is checked before any continuation.
    pub async fn get_prompt_with_async_mrtr_retry<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: HashMap<String, String>,
        respond: F,
    ) -> McpResult<CoreResult>
    where
        F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
    {
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            "prompts/get",
            serde_json::json!({"name": name, "arguments": arguments}),
            OperationMrtrResponder::<SyncMrtrResponderFn, F>::Async(respond),
            false,
        )
        .await
    }

    /// Reads a resource, fulfilling input-required results through installed handlers.
    ///
    /// The original caller context, cancellation token, absolute deadline, and
    /// resource URI remain bound across all rounds. Without installed modern
    /// handlers, an input-required result is returned directly to the caller.
    /// Complete first-round results honor the connection's cache policy;
    /// input-required results and every continuation remain uncached.
    pub async fn read_resource(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        uri: &str,
    ) -> McpResult<CoreResult> {
        self.follow_installed_mrtr(
            cx,
            cancellation,
            "resources/read",
            serde_json::json!({"uri": uri}),
        )
        .await
    }

    /// Gets a prompt with the same bounded MRTR lifecycle as a tool or resource.
    ///
    /// Continuations retain the original name and arguments, and carry only
    /// the latest input responses and opaque request state. Failed requests
    /// are never retried automatically.
    pub async fn get_prompt(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        name: &str,
        arguments: HashMap<String, String>,
    ) -> McpResult<CoreResult> {
        self.follow_installed_mrtr(
            cx,
            cancellation,
            "prompts/get",
            serde_json::json!({"name": name, "arguments": arguments}),
        )
        .await
    }

    pub(super) async fn follow_installed_mrtr(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        original_parameters: Value,
    ) -> McpResult<CoreResult> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        let responder: OperationMrtrResponder =
            OperationMrtrResponder::Installed(self.reverse_request_handlers.clone());
        if !responder.has_handler() {
            return self
                .cached_core_request(
                    cx,
                    cancellation,
                    method,
                    original_parameters,
                    FinalCachePolicy::Reuse,
                )
                .await
                .map(|(result, _)| result);
        }
        let deadline = mrtr_operation_deadline(cx, self.timeout_policy)?;
        self.follow_mrtr(
            cx,
            cancellation,
            deadline,
            method,
            original_parameters,
            responder,
            false,
        )
        .await
    }

    pub(super) async fn follow_mrtr<F, A>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        method: &str,
        original_parameters: Value,
        mut responder: OperationMrtrResponder<F, A>,
        allow_tasks: bool,
    ) -> McpResult<CoreResult>
    where
        F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
    {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        let deadline = deadline.min(mrtr_operation_deadline(cx, self.timeout_policy)?);
        let mut driver = MrtrDriver::new(
            cx,
            deadline,
            MrtrDriverLimits::new(MAX_MRTR_CONTINUATION_ROUNDS, MAX_MRTR_TOTAL_INPUT_RESPONSES)?,
        )?;
        // Freeze the exact capability leaves transmitted on the original
        // request. A peer descriptor or a handler's presence never grants a
        // capability the request withheld. Tasks may be retained only by the
        // explicit Tasks entrypoints, after their local negotiation preflight.
        let original_parameters = self.parameters_with_tasks(original_parameters, allow_tasks)?;
        let capabilities = original_parameters["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY].clone();
        let mut completed = None;
        // The operation guard can stop before polling a suspended send again.
        // Keep that round's execution alive until we inspect its elected reply.
        let mut staged = SubmissionAttempt::default();
        let wait = self.drive_batch.wait();
        let operation = async {
            let mut parameters = original_parameters.clone();
            let mut first_round = true;
            loop {
                driver.before_request()?;
                let result = if allow_tasks {
                    // Every continuation preserves the original opt-in. Going
                    // through ordinary request_core would strip Tasks and
                    // reject a Task that the peer creates after receiving input.
                    let mut execution = self
                        .execute_core_admitted(
                            cx,
                            cancellation,
                            method,
                            parameters,
                            self.timeout_policy,
                            true,
                            Some(&mut staged),
                        )
                        .await?;
                    loop {
                        match self.next_event(cx, cancellation, &mut execution).await? {
                            Some(MemoryRequestEvent::Result(result)) => break *result,
                            Some(MemoryRequestEvent::Notification(_)) => {}
                            None => {
                                return Err(McpError::internal_error(
                                    "Memory MRTR execution ended without its result",
                                ));
                            }
                        }
                    }
                } else if first_round {
                    first_round = false;
                    self.cached_core_request(
                        cx,
                        cancellation,
                        method,
                        parameters,
                        FinalCachePolicy::Reuse,
                    )
                    .await?
                    .0
                } else {
                    self.request_core(cx, cancellation, method, parameters)
                        .await?
                };
                if allow_tasks && is_task_receipt(&result) {
                    // The peer has accepted independently running work. Retain
                    // its admitted identifier even if cancellation arrives in
                    // this same poll; no continuation or retry follows it.
                    completed = Some(result);
                    return Ok(());
                }
                check_mrtr_operation(cx, Some(cancellation), deadline)?;
                let Some(input_required) = mrtr_input_required_for_method(method, &result) else {
                    completed = Some(result);
                    return Ok(());
                };
                driver.begin_continuation()?;
                let responses = responder
                    .respond(
                        cx,
                        Some(cancellation),
                        deadline,
                        &mut driver,
                        &capabilities,
                        input_required,
                    )
                    .await?;
                parameters =
                    mrtr_retry_parameters(original_parameters.clone(), input_required, responses)?;
            }
        };
        let outcome: McpResult<()> = Box::pin(guard_mrtr_operation(
            cx,
            Some(cancellation),
            deadline,
            wait,
            operation,
        ))
        .await;
        if let Err(error) = outcome {
            if !allow_tasks {
                return Err(error);
            }
            // The deadline guard can stop before polling a stalled flush or
            // just after a round completes. Only a typed Task wins either race.
            // Read the elected response without driving I/O or callbacks, and
            // preserve the original error if the peer sent an invalid result.
            if let Some(mut execution) = staged.execution
                && execution.has_final_response()
                && let Ok(Some(result)) = self.try_take_core_result(&mut execution)
            {
                completed = Some(*result);
            }
            return completed.filter(is_task_receipt).ok_or(error);
        }
        completed.ok_or_else(|| McpError::internal_error("Memory MRTR result is absent"))
    }
}

#[cfg(test)]
mod tests {
    use std::future::{Future, poll_fn};
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;
    use std::time::Duration;

    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_core::{McpError, McpErrorCode};
    use fastmcp_protocol::{
        ClientCapabilities, ClientInfo, FinalCoreResult, JsonRpcMessage, JsonRpcRequest,
        JsonRpcResponse, RequestId,
    };
    use fastmcp_transport::memory::{MemoryTransport, create_memory_transport_pair_with_capacity};
    use serde_json::json;

    use super::*;
    use crate::memory::{MemoryRequestEvent, MemoryRequestExecution};
    use crate::{FinalEmbeddedRootsListResult, RequestTimeoutPolicy, ReverseRequestCancellation};

    fn run<F: Future<Output = ()>>(test: impl FnOnce(Cx) -> F) {
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            assert!(cx.blocking_pool_handle().is_none());
            asupersync::time::timeout(cx.now(), Duration::from_secs(8), test(cx))
                .await
                .expect("memory MRTR must make progress on its caller's runtime");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    fn builder() -> MemoryClientBuilder {
        MemoryClient::builder(ClientInfo {
            name: "memory-interaction-client".to_owned(),
            version: "1".to_owned(),
        })
    }

    fn response(id: i64, result: Value) -> JsonRpcMessage {
        JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), result))
    }

    fn tools() -> Value {
        json!({"resultType":"complete", "tools":[], "ttlMs":0, "cacheScope":"private"})
    }

    fn input(state: &str) -> Value {
        json!({
            "resultType": "input_required",
            "requestState": state,
            "inputRequests": {"roots": {"method": "roots/list"}},
        })
    }

    async fn receive(cx: &Cx, peer: &mut MemoryTransport, method: &str, id: i64) -> JsonRpcRequest {
        let JsonRpcMessage::Request(request) = peer.recv_async(cx).await.unwrap() else {
            panic!("expected one client request");
        };
        assert_eq!(request.method, method);
        assert_eq!(request.id, Some(RequestId::Number(id)));
        request
    }

    async fn connected(
        cx: &Cx,
        builder: MemoryClientBuilder,
        extensions: Value,
    ) -> (MemoryClient, MemoryTransport) {
        connected_with_capacity(cx, builder, extensions, 1).await
    }

    async fn connected_with_capacity(
        cx: &Cx,
        builder: MemoryClientBuilder,
        extensions: Value,
        capacity: usize,
    ) -> (MemoryClient, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(capacity);
        peer.send_async(
            cx,
            &response(
                1,
                json!({
                    "resultType":"complete", "supportedVersions":["2026-07-28"],
                    "capabilities":{"extensions":extensions}, "ttlMs":0, "cacheScope":"private",
                }),
            ),
        )
        .await
        .unwrap();
        let client = builder.connect(cx, transport).await.unwrap();
        let discovery = receive(cx, &mut peer, "server/discover", 1).await;
        assert!(
            discovery.params.unwrap()["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY]
                .get("roots")
                .is_some()
        );
        (client, peer)
    }

    fn roots_handler(calls: &Arc<AtomicUsize>) -> ReverseRequestHandlers {
        let calls = Arc::clone(calls);
        ReverseRequestHandlers::new().with_modern_roots_list(move |cx, _, _| {
            assert!(cx.blocking_pool_handle().is_none());
            calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async { Ok(FinalEmbeddedRootsListResult { roots: Vec::new() }) })
        })
    }

    async fn finish(
        cx: &Cx,
        client: &mut MemoryClient,
        execution: &mut MemoryRequestExecution,
    ) -> CoreResult {
        loop {
            match client
                .next_event(cx, &McpRequestCancellation::new(), execution)
                .await
                .unwrap()
            {
                Some(MemoryRequestEvent::Notification(_)) => {}
                Some(MemoryRequestEvent::Result(result)) => return *result,
                None => panic!("the independent request must retain its result"),
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Verb {
        Tool,
        Resource,
        Prompt,
    }

    impl Verb {
        fn method(self) -> &'static str {
            match self {
                Self::Tool => "tools/call",
                Self::Resource => "resources/read",
                Self::Prompt => "prompts/get",
            }
        }

        fn original(self) -> Value {
            match self {
                Self::Tool => json!({"name":"interactive", "arguments":{"value":"résumé 東京"}}),
                Self::Resource => json!({"uri":"file:///interaction-resource"}),
                Self::Prompt => json!({"name":"interactive", "arguments":{"value":"résumé 東京"}}),
            }
        }

        fn completed(self) -> Value {
            let mut result = match self {
                Self::Tool => json!({"resultType":"complete", "content":[]}),
                Self::Resource => json!({
                    "resultType":"complete", "contents":[], "ttlMs":0, "cacheScope":"private",
                }),
                Self::Prompt => json!({"resultType":"complete", "messages":[]}),
            };
            result["com.example/receipt"] = json!({"value":"résumé 東京"});
            result["com.example/receipt"]["exact"] = Value::Number(
                "7.30e-2"
                    .parse::<serde_json::Number>()
                    .expect("valid JSON number"),
            );
            result
        }

        async fn call(
            self,
            cx: &Cx,
            client: &mut MemoryClient,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<CoreResult> {
            match self {
                Self::Tool => {
                    client
                        .call_tool(
                            cx,
                            cancellation,
                            "interactive",
                            json!({"value":"résumé 東京"}),
                        )
                        .await
                }
                Self::Resource => {
                    client
                        .read_resource(cx, cancellation, "file:///interaction-resource")
                        .await
                }
                Self::Prompt => {
                    client
                        .get_prompt(
                            cx,
                            cancellation,
                            "interactive",
                            HashMap::from([("value".to_owned(), "résumé 東京".to_owned())]),
                        )
                        .await
                }
            }
        }

        async fn call_with_responder<F>(
            self,
            cx: &Cx,
            client: &mut MemoryClient,
            cancellation: &McpRequestCancellation,
            deadline: Instant,
            respond: F,
        ) -> McpResult<CoreResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            match self {
                Self::Tool => {
                    client
                        .call_tool_with_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            "interactive",
                            json!({"value":"résumé 東京"}),
                            respond,
                        )
                        .await
                }
                Self::Resource => {
                    client
                        .read_resource_with_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            "file:///interaction-resource",
                            respond,
                        )
                        .await
                }
                Self::Prompt => {
                    client
                        .get_prompt_with_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            "interactive",
                            HashMap::from([("value".to_owned(), "résumé 東京".to_owned())]),
                            respond,
                        )
                        .await
                }
            }
        }

        async fn call_with_async_responder<F>(
            self,
            cx: &Cx,
            client: &mut MemoryClient,
            cancellation: &McpRequestCancellation,
            deadline: Instant,
            respond: F,
        ) -> McpResult<CoreResult>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            match self {
                Self::Tool => {
                    client
                        .call_tool_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            "interactive",
                            json!({"value":"résumé 東京"}),
                            respond,
                        )
                        .await
                }
                Self::Resource => {
                    client
                        .read_resource_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            "file:///interaction-resource",
                            respond,
                        )
                        .await
                }
                Self::Prompt => {
                    client
                        .get_prompt_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            "interactive",
                            HashMap::from([("value".to_owned(), "résumé 東京".to_owned())]),
                            respond,
                        )
                        .await
                }
            }
        }

        fn assert_completed(self, result: CoreResult) {
            // `encode_complete_result`, not `serde_json::to_string`.
            // `CompleteResult<T>` derives only Debug + Clone -- deliberately,
            // because serde cannot carry what this test asserts. The exact
            // number `7.30e-2` survives only through the ExactJsonValue
            // algebra; a serde round trip would re-emit it as `0.073` and the
            // `contains("7.30e-2")` assertion below would fail even though the
            // product had preserved it correctly. `Vec::new()` / `&[]` claim no
            // known members, which is the shape every other call site in this
            // crate uses (core_listen.rs:95/406, tasks/listen.rs:122/386), and
            // it is right here because `com.example/receipt` is an unknown
            // top-level member and therefore rides in `extras`.
            // A generic `fn`, not a closure: the three arms carry three
            // different payload types and a closure is monomorphic, so one
            // closure cannot serve all three.
            fn encode<T>(result: &fastmcp_protocol::CompleteResult<T>) -> String {
                fastmcp_protocol::encode_complete_result(
                    &result.meta,
                    Vec::new(),
                    &[],
                    &result.extras,
                )
                .expect("a decoded complete result re-encodes")
            }
            let source = match (self, result) {
                (Self::Tool, CoreResult::Final(FinalCoreResult::ToolsCall { result, .. })) => {
                    encode(&result)
                }
                (
                    Self::Resource,
                    CoreResult::Final(FinalCoreResult::ResourcesRead { result, .. }),
                ) => encode(&result),
                (Self::Prompt, CoreResult::Final(FinalCoreResult::PromptsGet { result, .. })) => {
                    encode(&result)
                }
                _ => panic!("MRTR must preserve its exact method result family"),
            };
            let result: Value = serde_json::from_str(&source).unwrap();
            assert_eq!(result["com.example/receipt"]["value"], "résumé 東京");
            assert!(source.contains("7.30e-2"));
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    fn answer_roots(input: &InputRequiredResult) -> McpResult<MrtrInputResponses> {
        Ok(input
            .input_requests()
            .into_iter()
            .flat_map(|requests| requests.members())
            .map(|member| (member.name.clone(), json!({"roots":[]})))
            .collect())
    }

    fn explicit_builder() -> MemoryClientBuilder {
        builder().capabilities(serde_json::from_value(json!({"roots":{}})).unwrap())
    }

    #[test]
    fn memory_explicit_mrtr_all_verbs_preserve_request_and_exact_result_across_rounds() {
        fn assert_send<T: Send>(_: T) {}

        run(|cx| async move {
            for verb in [Verb::Tool, Verb::Resource, Verb::Prompt] {
                for installed in [false, true] {
                    let installed_calls = Arc::new(AtomicUsize::new(0));
                    let builder = if installed {
                        explicit_builder().reverse_request_handlers(roots_handler(&installed_calls))
                    } else {
                        explicit_builder()
                    };
                    let (mut client, mut peer) = connected(&cx, builder, json!({})).await;
                    // These unpolled futures prove the installed-handler and
                    // explicit-responder APIs remain Send without dispatching
                    // another operation or duplicating their runtime tests.
                    let cancellation = McpRequestCancellation::new();
                    assert_send(client.call_tool(&cx, &cancellation, "interactive", json!({})));
                    assert_send(client.call_tool_with_mrtr_retry(
                        &cx,
                        &cancellation,
                        Instant::now() + Duration::from_secs(5),
                        "interactive",
                        json!({}),
                        answer_roots,
                    ));
                    let mut serving = cx
                        .spawn(move |peer_cx| async move {
                            let original = receive(&peer_cx, &mut peer, verb.method(), 2)
                                .await
                                .params
                                .unwrap();
                            for (key, value) in verb.original().as_object().unwrap() {
                                assert_eq!(&original[key], value);
                            }
                            let challenges = [
                                json!({"resultType":"input_required", "requestState":"first",
                                    "inputRequests":{"first":{"method":"roots/list"}}}),
                                json!({"resultType":"input_required",
                                    "inputRequests":{"second":{"method":"roots/list"}}}),
                                json!({"resultType":"input_required", "requestState":"third"}),
                            ];
                            for (round, challenge) in challenges.into_iter().enumerate() {
                                let id = i64::try_from(round).unwrap() + 2;
                                peer.send_async(&peer_cx, &response(id, challenge.clone()))
                                    .await
                                    .unwrap();
                                let mut retry = receive(&peer_cx, &mut peer, verb.method(), id + 1)
                                    .await
                                    .params
                                    .unwrap();
                                assert_eq!(
                                    retry.get("requestState"),
                                    challenge.get("requestState")
                                );
                                let expected_responses = match round {
                                    0 => Some(json!({"first":{"roots":[]}})),
                                    1 => Some(json!({"second":{"roots":[]}})),
                                    _ => None,
                                };
                                assert_eq!(
                                    retry.get("inputResponses"),
                                    expected_responses.as_ref()
                                );
                                retry.as_object_mut().unwrap().remove("requestState");
                                retry.as_object_mut().unwrap().remove("inputResponses");
                                assert_eq!(retry, original);
                            }
                            let mut complete = verb.completed();
                            if matches!(verb, Verb::Resource) {
                                complete["ttlMs"] = json!(60_000);
                            }
                            peer.send_async(&peer_cx, &response(5, complete))
                                .await
                                .unwrap();
                            peer
                        })
                        .unwrap();
                    let mut states = Vec::new();
                    let result = verb
                        .call_with_responder(
                            &cx,
                            &mut client,
                            &McpRequestCancellation::new(),
                            Instant::now() + Duration::from_secs(5),
                            |input| {
                                states.push(input.request_state().map(str::to_owned));
                                answer_roots(input)
                            },
                        )
                        .await
                        .unwrap();
                    verb.assert_completed(result);
                    assert_eq!(
                        states,
                        [Some("first".to_owned()), None, Some("third".to_owned())]
                    );
                    assert_eq!(installed_calls.load(Ordering::Acquire), 0);
                    assert_eq!(client.next_id, 6);
                    assert_eq!(client.final_result_cache_stats().fills, 0);
                    let _peer = serving.join(&cx).await.unwrap();
                    client.close(&cx).unwrap();
                }
            }
        });
    }

    #[test]
    fn memory_explicit_mrtr_admits_the_whole_capability_batch_before_callback() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx, explicit_builder(), json!({})).await;
            let mut serving = cx
                .spawn(move |peer_cx| async move {
                    receive(&peer_cx, &mut peer, "tools/call", 2).await;
                    let mut challenge = input("not-replayed");
                    challenge["inputRequests"]["undeclared"] = json!({
                        "method":"elicitation/create",
                        "params":{"mode":"form", "message":"Approve",
                            "requestedSchema":{"type":"object", "properties":{}}},
                    });
                    peer.send_async(&peer_cx, &response(2, challenge))
                        .await
                        .unwrap();
                    receive(&peer_cx, &mut peer, "tools/list", 3).await;
                    peer.send_async(&peer_cx, &response(3, tools()))
                        .await
                        .unwrap();
                    peer
                })
                .unwrap();
            let mut calls = 0;
            let error = Verb::Tool
                .call_with_responder(
                    &cx,
                    &mut client,
                    &McpRequestCancellation::new(),
                    Instant::now() + Duration::from_secs(5),
                    |input| {
                        calls += 1;
                        answer_roots(input)
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert!(error.message.contains("unadvertised client capability"));
            assert_eq!(calls, 0);
            assert_eq!(client.next_id, 3);
            client
                .list_tools(&cx, &McpRequestCancellation::new(), None)
                .await
                .unwrap();
            let _peer = serving.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_explicit_mrtr_rejected_or_cancelled_responder_never_sends_a_continuation() {
        #[derive(Clone, Copy)]
        enum Stop {
            Error,
            Cancel,
            MissingKey,
            WrongKey,
            Late,
        }
        run(|cx| async move {
            for stop in [
                Stop::Error,
                Stop::Cancel,
                Stop::MissingKey,
                Stop::WrongKey,
                Stop::Late,
            ] {
                let (mut client, mut peer) = connected(&cx, explicit_builder(), json!({})).await;
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        receive(&peer_cx, &mut peer, "tools/call", 2).await;
                        peer.send_async(&peer_cx, &response(2, input("not-replayed")))
                            .await
                            .unwrap();
                        receive(&peer_cx, &mut peer, "tools/list", 3).await;
                        peer.send_async(&peer_cx, &response(3, tools()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                let deadline = Instant::now()
                    + if matches!(stop, Stop::Late) {
                        Duration::from_millis(250)
                    } else {
                        Duration::from_secs(5)
                    };
                let mut calls = 0;
                let error = Verb::Tool
                    .call_with_responder(&cx, &mut client, &cancellation, deadline, |input| {
                        calls += 1;
                        match stop {
                            Stop::Error => Err(McpError::invalid_request("host declined input")),
                            Stop::Cancel => {
                                cancellation.cancel();
                                answer_roots(input)
                            }
                            Stop::MissingKey => Ok(MrtrInputResponses::new()),
                            Stop::WrongKey => Ok(MrtrInputResponses::from([(
                                "unrequested".to_owned(),
                                json!({"roots":[]}),
                            )])),
                            Stop::Late => {
                                // Synchronous callbacks cannot be preempted;
                                // their late answers must still be discarded.
                                std::thread::sleep(
                                    deadline.saturating_duration_since(Instant::now())
                                        + Duration::from_millis(1),
                                );
                                answer_roots(input)
                            }
                        }
                    })
                    .await
                    .unwrap_err();
                match stop {
                    Stop::Error => assert_eq!(error.message, "host declined input"),
                    Stop::Cancel => assert_eq!(error.code, McpErrorCode::RequestCancelled),
                    Stop::MissingKey | Stop::WrongKey => {
                        assert_eq!(error.code, McpErrorCode::InvalidParams);
                    }
                    Stop::Late => assert!(error.message.contains("deadline")),
                }
                assert_eq!(calls, 1);
                assert_eq!(client.next_id, 3);
                assert!(cx.checkpoint().is_ok());
                client
                    .list_tools(&cx, &McpRequestCancellation::new(), None)
                    .await
                    .unwrap();
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_explicit_mrtr_cancelled_or_expired_operation_has_no_effects() {
        run(|cx| async move {
            for cancelled in [false, true] {
                let (mut client, mut peer) = connected(&cx, explicit_builder(), json!({})).await;
                let cancellation = McpRequestCancellation::new();
                let deadline = if cancelled {
                    cancellation.cancel();
                    Instant::now() + Duration::from_secs(5)
                } else {
                    Instant::now()
                };
                let mut calls = 0;
                let error = Verb::Tool
                    .call_with_responder(&cx, &mut client, &cancellation, deadline, |input| {
                        calls += 1;
                        answer_roots(input)
                    })
                    .await
                    .unwrap_err();
                if cancelled {
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                } else {
                    assert!(error.message.contains("deadline"));
                }
                assert_eq!(calls, 0);
                assert_eq!(client.next_id, 2);
                peer.send_async(&cx, &response(2, tools())).await.unwrap();
                client
                    .list_tools(&cx, &McpRequestCancellation::new(), None)
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", 2).await;
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_explicit_mrtr_round_and_total_input_limits_precede_callback_effects() {
        run(|cx| async move {
            for total_limit in [false, true] {
                let (mut client, mut peer) = connected(&cx, explicit_builder(), json!({})).await;
                let (challenges, keys, expected_calls) = if total_limit {
                    (2, MAX_MRTR_TOTAL_INPUT_RESPONSES / 2 + 1, 1)
                } else {
                    (
                        MAX_MRTR_CONTINUATION_ROUNDS + 1,
                        1,
                        MAX_MRTR_CONTINUATION_ROUNDS,
                    )
                };
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        for round in 0..challenges {
                            let id = i64::try_from(round).unwrap() + 2;
                            receive(&peer_cx, &mut peer, "tools/call", id).await;
                            let inputs = (0..keys)
                                .map(|key| (format!("roots-{key}"), json!({"method":"roots/list"})))
                                .collect::<serde_json::Map<_, _>>();
                            peer.send_async(&peer_cx, &response(id, json!({
                                "resultType":"input_required", "requestState":format!("round-{round}"),
                                "inputRequests":inputs,
                            }))).await.unwrap();
                        }
                        let id = i64::try_from(challenges).unwrap() + 2;
                        receive(&peer_cx, &mut peer, "tools/list", id).await;
                        peer.send_async(&peer_cx, &response(id, tools())).await.unwrap();
                        peer
                    })
                    .unwrap();
                let mut calls = 0;
                let cancellation = McpRequestCancellation::new();
                let error = Verb::Tool
                    .call_with_responder(
                        &cx,
                        &mut client,
                        &cancellation,
                        Instant::now() + Duration::from_secs(5),
                        |input| {
                            calls += 1;
                            answer_roots(input)
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert!(error.message.contains(if total_limit {
                    "total input-response limit"
                } else {
                    "continuation-round limit"
                }));
                assert_eq!(calls, expected_calls);
                assert_eq!(client.next_id, i64::try_from(challenges).unwrap() + 2);
                client.list_tools(&cx, &cancellation, None).await.unwrap();
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_cache_resource_reads_invalidate_on_queued_resource_and_catalog_changes() {
        run(|cx| async move {
            for notification_method in [
                "notifications/resources/updated",
                "notifications/resources/list_changed",
            ] {
                let capabilities = serde_json::from_value(json!({"roots":{}})).unwrap();
                let (mut client, mut peer) =
                    connected(&cx, builder().capabilities(capabilities), json!({})).await;
                let token = McpRequestCancellation::new();
                let mut complete = Verb::Resource.completed();
                complete["ttlMs"] = json!(60_000);
                for (id, uri) in [(2, "file:///one"), (3, "file:///two")] {
                    peer.send_async(&cx, &response(id, complete.clone()))
                        .await
                        .unwrap();
                    Verb::Resource
                        .assert_completed(client.read_resource(&cx, &token, uri).await.unwrap());
                    assert_eq!(
                        receive(&cx, &mut peer, "resources/read", id)
                            .await
                            .params
                            .unwrap()["uri"],
                        uri
                    );
                    Verb::Resource
                        .assert_completed(client.read_resource(&cx, &token, uri).await.unwrap());
                }
                assert_eq!(client.next_id, 4);
                assert_eq!(client.final_result_cache_stats().hits, 2);
                peer.send_async(
                    &cx,
                    &JsonRpcMessage::Request(JsonRpcRequest::notification(
                        notification_method,
                        Some(if notification_method.ends_with("/updated") {
                            json!({"uri":"file:///one"})
                        } else {
                            json!({})
                        }),
                    )),
                )
                .await
                .unwrap();
                let is_updated = notification_method.ends_with("/updated");
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        let expected: &[(i64, &str)] = if is_updated {
                            &[(4, "file:///one")]
                        } else {
                            &[(4, "file:///one"), (5, "file:///two")]
                        };
                        for &(id, uri) in expected {
                            assert_eq!(
                                receive(&peer_cx, &mut peer, "resources/read", id)
                                    .await
                                    .params
                                    .unwrap()["uri"],
                                uri
                            );
                            peer.send_async(&peer_cx, &response(id, complete.clone()))
                                .await
                                .unwrap();
                        }
                        peer
                    })
                    .unwrap();
                // Targeted `notifications/resources/updated` invalidates only
                // the matching URI (preserving unrelated `file:///two`), while
                // `notifications/resources/list_changed` invalidates every URI.
                for uri in ["file:///one", "file:///two"] {
                    Verb::Resource
                        .assert_completed(client.read_resource(&cx, &token, uri).await.unwrap());
                }
                assert_eq!(
                    client.final_result_cache_stats().hits,
                    if is_updated { 3 } else { 2 }
                );
                assert_eq!(client.take_server_notifications().len(), 1);
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_cache_prompt_get_and_input_required_cache_lookalikes_remain_uncached() {
        run(|cx| async move {
            for verb in [Verb::Resource, Verb::Prompt] {
                let capabilities = serde_json::from_value(json!({"roots":{}})).unwrap();
                let (mut client, mut peer) =
                    connected(&cx, builder().capabilities(capabilities), json!({})).await;
                let token = McpRequestCancellation::new();
                for id in 2..=3 {
                    let result = match verb {
                        Verb::Resource => json!({
                            "resultType":"input_required", "requestState":"manual",
                            "ttlMs":60_000, "cacheScope":"public", "nextCursor":"inert",
                        }),
                        Verb::Prompt => json!({
                            "resultType":"complete", "messages":[],
                            "ttlMs":60_000, "cacheScope":"public", "nextCursor":"inert",
                        }),
                        Verb::Tool => unreachable!(),
                    };
                    peer.send_async(&cx, &response(id, result)).await.unwrap();
                    let result = verb.call(&cx, &mut client, &token).await.unwrap();
                    assert!(matches!(
                        result,
                        CoreResult::Final(
                            FinalCoreResult::ResourcesReadInputRequired { .. }
                                | FinalCoreResult::PromptsGet { .. }
                        )
                    ));
                    receive(&cx, &mut peer, verb.method(), id).await;
                }
                assert_eq!(client.final_result_cache_stats().fills, 0);
                assert_eq!(client.final_result_cache_stats().hits, 0);
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_cache_mrtr_continuation_results_and_raw_requests_do_not_fill() {
        run(|cx| async move {
            let calls = Arc::new(AtomicUsize::new(0));
            let (mut client, mut peer) = connected(
                &cx,
                builder().reverse_request_handlers(roots_handler(&calls)),
                json!({}),
            )
            .await;
            let mut serving = cx
                .spawn(move |peer_cx| async move {
                    let mut complete = Verb::Resource.completed();
                    complete["ttlMs"] = json!(60_000);
                    for first_id in [2, 4] {
                        let original =
                            receive(&peer_cx, &mut peer, "resources/read", first_id).await;
                        assert!(original.params.unwrap().get("requestState").is_none());
                        peer.send_async(&peer_cx, &response(first_id, input("once-per-operation")))
                            .await
                            .unwrap();
                        let continuation =
                            receive(&peer_cx, &mut peer, "resources/read", first_id + 1).await;
                        assert_eq!(
                            continuation.params.unwrap()["requestState"],
                            "once-per-operation"
                        );
                        peer.send_async(&peer_cx, &response(first_id + 1, complete.clone()))
                            .await
                            .unwrap();
                    }
                    for id in 6..=7 {
                        receive(&peer_cx, &mut peer, "resources/read", id).await;
                        peer.send_async(&peer_cx, &response(id, complete.clone()))
                            .await
                            .unwrap();
                    }
                    peer
                })
                .unwrap();
            let token = McpRequestCancellation::new();
            for _ in 0..2 {
                Verb::Resource
                    .assert_completed(Verb::Resource.call(&cx, &mut client, &token).await.unwrap());
            }
            assert_eq!(
                calls.load(Ordering::Acquire),
                2,
                "a prior continuation cannot suppress a later interaction"
            );
            for _ in 0..2 {
                client
                    .request_core(&cx, &token, "resources/read", Verb::Resource.original())
                    .await
                    .unwrap();
            }
            assert_eq!(client.final_result_cache_stats().fills, 0);
            assert_eq!(client.final_result_cache_stats().hits, 0);
            assert_eq!(client.next_id, 8);
            let _peer = serving.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_mrtr_sampling_budget_spans_successors_and_resets_for_new_operations() {
        run(|cx| async move {
            for maximum in [15, 16] {
                let roots = Arc::new(AtomicUsize::new(0));
                let samples = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&samples);
                let handlers = roots_handler(&roots)
                    .with_modern_sampling_token_limits(8, maximum)
                    .with_modern_sampling_create_message(move |_, _, params| {
                        assert_eq!(params.max_tokens.as_u32(), Some(8));
                        called.fetch_add(1, Ordering::SeqCst);
                        Box::pin(async {
                            Ok(serde_json::from_value(json!({
                                "role":"assistant", "model":"fixture",
                                "content":{"type":"text","text":"sampled"}
                            }))
                            .unwrap())
                        })
                    });
                let (mut client, mut peer) =
                    connected(&cx, builder().reverse_request_handlers(handlers), json!({})).await;
                let verb = Verb::Tool;
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        let first = json!({
                            "resultType":"input_required", "requestState":"first",
                            "inputRequests":{"sample":{"method":"sampling/createMessage","params":{
                                "messages":[{"role":"user","content":{"type":"text","text":"hi"}}],
                                "maxTokens":8
                            }}}
                        });
                        let mut id = 2;
                        for operation in 0..2 {
                            let start = receive(&peer_cx, &mut peer, verb.method(), id).await;
                            assert!(start.params.unwrap().get("requestState").is_none());
                            peer.send_async(&peer_cx, &response(id, first.clone()))
                                .await
                                .unwrap();
                            id += 1;
                            let retry = receive(&peer_cx, &mut peer, verb.method(), id).await;
                            let params = retry.params.unwrap();
                            assert_eq!(params["requestState"], "first");
                            assert_eq!(params["inputResponses"]["sample"]["model"], "fixture");
                            if operation == 0 {
                                let mut second = input("second");
                                second["inputRequests"]["sample"] =
                                    first["inputRequests"]["sample"].clone();
                                peer.send_async(&peer_cx, &response(id, second))
                                    .await
                                    .unwrap();
                                id += 1;
                                if maximum == 15 {
                                    continue;
                                }
                                let retry = receive(&peer_cx, &mut peer, verb.method(), id).await;
                                let params = retry.params.unwrap();
                                assert_eq!(params["requestState"], "second");
                                assert_eq!(params["inputResponses"]["roots"], json!({"roots":[]}));
                                assert_eq!(params["inputResponses"]["sample"]["model"], "fixture");
                            }
                            peer.send_async(&peer_cx, &response(id, verb.completed()))
                                .await
                                .unwrap();
                            id += 1;
                        }
                        peer
                    })
                    .unwrap();
                let live = McpRequestCancellation::new();
                let result = verb.call(&cx, &mut client, &live).await;
                if maximum == 15 {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InvalidParams);
                    assert_eq!(error.message, "MRTR sampling token limit exceeded");
                    assert_eq!(client.next_id, 4);
                } else {
                    verb.assert_completed(result.unwrap());
                    assert_eq!(client.next_id, 5);
                }
                let admitted = usize::from(maximum == 16);
                assert_eq!(samples.load(Ordering::SeqCst), 1 + admitted);
                assert_eq!(roots.load(Ordering::SeqCst), admitted);
                verb.assert_completed(verb.call(&cx, &mut client, &live).await.unwrap());
                assert_eq!(samples.load(Ordering::SeqCst), 2 + admitted);
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_mrtr_all_verbs_preserve_original_parameters_and_replace_round_state() {
        run(|cx| async move {
            for verb in [Verb::Tool, Verb::Resource, Verb::Prompt] {
                let calls = Arc::new(AtomicUsize::new(0));
                let (mut client, mut peer) = connected(
                    &cx,
                    builder().reverse_request_handlers(roots_handler(&calls)),
                    json!({}),
                )
                .await;
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        let original = receive(&peer_cx, &mut peer, verb.method(), 2).await;
                        let original = original.params.unwrap();
                        let mut plain = original.clone();
                        plain.as_object_mut().unwrap().remove("_meta");
                        assert_eq!(plain, verb.original());
                        assert_eq!(
                            original["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                            "memory-interaction-client",
                        );
                        peer.send_async(&peer_cx, &response(2, input("first-state")))
                            .await
                            .unwrap();

                        let first = receive(&peer_cx, &mut peer, verb.method(), 3).await;
                        let mut expected = original.clone();
                        expected["requestState"] = json!("first-state");
                        expected["inputResponses"] = json!({"roots":{"roots":[]}});
                        assert_eq!(first.params.unwrap(), expected);
                        peer.send_async(
                            &peer_cx,
                            &response(
                                3,
                                json!({
                                    "resultType":"input_required", "requestState":"second-state",
                                }),
                            ),
                        )
                        .await
                        .unwrap();

                        let second = receive(&peer_cx, &mut peer, verb.method(), 4).await;
                        let mut expected = original;
                        expected["requestState"] = json!("second-state");
                        assert_eq!(
                            second.params.unwrap(),
                            expected,
                            "a state-only round must not replay old input responses"
                        );
                        peer.send_async(&peer_cx, &response(4, verb.completed()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let result = verb
                    .call(&cx, &mut client, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                verb.assert_completed(result);
                assert_eq!(calls.load(Ordering::Acquire), 1);
                assert_eq!(client.next_id, 5);
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
                assert!(cx.checkpoint().is_ok());
            }
        });
    }

    #[test]
    fn memory_mrtr_without_handlers_returns_input_required_for_manual_continuation() {
        run(|cx| async move {
            for verb in [Verb::Tool, Verb::Resource, Verb::Prompt] {
                let capabilities = serde_json::from_value(json!({"roots":{}})).unwrap();
                let (mut client, mut peer) =
                    connected(&cx, builder().capabilities(capabilities), json!({})).await;
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        receive(&peer_cx, &mut peer, verb.method(), 2).await;
                        peer.send_async(&peer_cx, &response(2, input("manual-state")))
                            .await
                            .unwrap();
                        receive(&peer_cx, &mut peer, "tools/list", 3).await;
                        peer.send_async(&peer_cx, &response(3, tools()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                let result = verb.call(&cx, &mut client, &cancellation).await.unwrap();
                let required = match (verb, result) {
                    (
                        Verb::Tool,
                        CoreResult::Final(FinalCoreResult::ToolsCallInputRequired {
                            result, ..
                        }),
                    )
                    | (
                        Verb::Resource,
                        CoreResult::Final(FinalCoreResult::ResourcesReadInputRequired {
                            result,
                            ..
                        }),
                    )
                    | (
                        Verb::Prompt,
                        CoreResult::Final(FinalCoreResult::PromptsGetInputRequired {
                            result, ..
                        }),
                    ) => result,
                    _ => panic!("unconfigured clients retain the typed input-required result"),
                };
                assert_eq!(required.request_state(), Some("manual-state"));
                assert_eq!(client.next_id, 3);
                client.list_tools(&cx, &cancellation, None).await.unwrap();
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_mrtr_admits_the_complete_input_batch_before_any_handler_effect() {
        run(|cx| async move {
            // The first case has an unadvertised capability; the second
            // advertises it for manual resolution but installs no handler.
            // Neither may invoke the otherwise valid roots sibling first.
            for advertise_sampling in [false, true] {
                let calls = Arc::new(AtomicUsize::new(0));
                let capabilities: ClientCapabilities =
                    serde_json::from_value(if advertise_sampling {
                        json!({"sampling":{}})
                    } else {
                        json!({})
                    })
                    .unwrap();
                let (mut client, mut peer) = connected(
                    &cx,
                    builder()
                        .capabilities(capabilities)
                        .reverse_request_handlers(roots_handler(&calls)),
                    json!({}),
                )
                .await;
                let cancellation = McpRequestCancellation::new();
                let mut sibling = client
                    .execute_core(&cx, &cancellation, "tools/list", json!({}))
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", 2).await;
                let mut serving = cx.spawn(move |peer_cx| async move {
                    receive(&peer_cx, &mut peer, "tools/call", 3).await;
                    peer.send_async(&peer_cx, &response(2, tools())).await.unwrap();
                    peer.send_async(&peer_cx, &response(3, json!({
                        "resultType":"input_required", "requestState":"not-replayed",
                        "inputRequests":{
                            "a-roots":{"method":"roots/list"},
                            "z-sampling":{"method":"sampling/createMessage","params":{
                                "messages":[{"role":"user","content":{"type":"text","text":"hello"}}],
                                "maxTokens":16,
                            }},
                        },
                    }))).await.unwrap();
                    receive(&peer_cx, &mut peer, "tools/list", 4).await;
                    peer.send_async(&peer_cx, &response(4, tools())).await.unwrap();
                    peer
                }).unwrap();
                let error = client
                    .call_tool(&cx, &cancellation, "interactive", json!({}))
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.code,
                    if advertise_sampling {
                        McpErrorCode::InvalidParams
                    } else {
                        McpErrorCode::InvalidRequest
                    }
                );
                assert_eq!(calls.load(Ordering::Acquire), 0);
                assert!(matches!(
                    finish(&cx, &mut client, &mut sibling).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
                assert!(matches!(
                    client.list_tools(&cx, &cancellation, None).await.unwrap(),
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
                assert_eq!(
                    client.next_id, 5,
                    "refusal must allocate no continuation ID"
                );
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_mrtr_callback_cancellation_and_panic_cannot_publish_a_continuation() {
        #[derive(Clone, Copy)]
        enum Stop {
            ConstructorCancel,
            PollCancel,
            ConstructorPanic,
            PollPanic,
        }
        run(|cx| async move {
            for stop in [
                Stop::ConstructorCancel,
                Stop::PollCancel,
                Stop::ConstructorPanic,
                Stop::PollPanic,
            ] {
                let calls = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&calls);
                let cancellation = McpRequestCancellation::new();
                let stop_request = cancellation.clone();
                let handlers =
                    ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
                        observed.fetch_add(1, Ordering::AcqRel);
                        if matches!(stop, Stop::ConstructorCancel) {
                            stop_request.cancel();
                        }
                        assert!(
                            !matches!(stop, Stop::ConstructorPanic),
                            "private constructor failure"
                        );
                        let stop_request = stop_request.clone();
                        Box::pin(async move {
                            if matches!(stop, Stop::PollCancel) {
                                stop_request.cancel();
                            }
                            assert!(!matches!(stop, Stop::PollPanic), "private poll failure");
                            Ok(FinalEmbeddedRootsListResult { roots: Vec::new() })
                        })
                    });
                let (mut client, mut peer) =
                    connected(&cx, builder().reverse_request_handlers(handlers), json!({})).await;
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        receive(&peer_cx, &mut peer, "tools/call", 2).await;
                        peer.send_async(&peer_cx, &response(2, input("private-state")))
                            .await
                            .unwrap();
                        let reused = receive(&peer_cx, &mut peer, "tools/list", 3).await;
                        assert!(reused.params.unwrap().get("requestState").is_none());
                        peer.send_async(&peer_cx, &response(3, tools()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let error = client
                    .call_tool(&cx, &cancellation, "interactive", json!({}))
                    .await
                    .unwrap_err();
                if matches!(stop, Stop::ConstructorCancel | Stop::PollCancel) {
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                } else {
                    assert_eq!(error.code, McpErrorCode::InternalError);
                    assert_eq!(error.message, "Client reverse request handler failed");
                    assert!(error.data.is_none());
                }
                assert_eq!(calls.load(Ordering::Acquire), 1);
                assert_eq!(client.next_id, 3);
                assert!(cx.checkpoint().is_ok());
                client
                    .list_tools(&cx, &McpRequestCancellation::new(), None)
                    .await
                    .unwrap();
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    struct CallbackDrop {
        dropped: Arc<AtomicUsize>,
        cancelled: Arc<AtomicUsize>,
        token: ReverseRequestCancellation,
    }

    impl Drop for CallbackDrop {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
            if self.token.is_cancel_requested() {
                self.cancelled.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    #[test]
    fn memory_mrtr_pending_callback_is_owned_through_cancel_drop_and_deadline() {
        #[derive(Clone, Copy)]
        enum Stop {
            Cancel,
            Drop,
            Deadline,
        }
        run(|cx| async move {
            for stop in [Stop::Cancel, Stop::Drop, Stop::Deadline] {
                let entered = Arc::new(AtomicUsize::new(0));
                let dropped = Arc::new(AtomicUsize::new(0));
                let cancelled = Arc::new(AtomicUsize::new(0));
                let observed_entered = Arc::clone(&entered);
                let observed_dropped = Arc::clone(&dropped);
                let observed_cancelled = Arc::clone(&cancelled);
                let handlers =
                    ReverseRequestHandlers::new().with_modern_roots_list(move |_, token, _| {
                        let guard = CallbackDrop {
                            dropped: Arc::clone(&observed_dropped),
                            cancelled: Arc::clone(&observed_cancelled),
                            token,
                        };
                        let entered = Arc::clone(&observed_entered);
                        Box::pin(async move {
                            let _guard = guard;
                            entered.fetch_add(1, Ordering::AcqRel);
                            // No self-wake: the enclosing operation must retain
                            // its own cancellation and deadline observation.
                            std::future::pending::<McpResult<FinalEmbeddedRootsListResult>>().await
                        })
                    });
                let builder = builder().reverse_request_handlers(handlers);
                let builder = if matches!(stop, Stop::Deadline) {
                    builder
                        .timeout_policy(
                            RequestTimeoutPolicy::new(
                                Duration::from_millis(300),
                                Duration::from_millis(300),
                            )
                            .unwrap(),
                        )
                        .unwrap()
                } else {
                    builder
                };
                let (mut client, mut peer) = connected(&cx, builder, json!({})).await;
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        receive(&peer_cx, &mut peer, "tools/call", 2).await;
                        peer.send_async(&peer_cx, &response(2, input("not-replayed")))
                            .await
                            .unwrap();
                        receive(&peer_cx, &mut peer, "tools/list", 3).await;
                        peer.send_async(&peer_cx, &response(3, tools()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                {
                    let mut operation =
                        pin!(client.call_tool(&cx, &cancellation, "interactive", json!({}),));
                    poll_fn(|task| {
                        assert!(operation.as_mut().poll(task).is_pending());
                        if entered.load(Ordering::Acquire) == 1 {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    match stop {
                        Stop::Drop => {}
                        Stop::Cancel => {
                            cancellation.cancel();
                            assert_eq!(
                                operation.await.unwrap_err().code,
                                McpErrorCode::RequestCancelled
                            );
                        }
                        Stop::Deadline => {
                            let error = operation.await.unwrap_err();
                            assert_eq!(error.code, McpErrorCode::InternalError);
                            assert!(error.message.contains("deadline"));
                        }
                    }
                }
                assert_eq!(dropped.load(Ordering::Acquire), 1);
                assert_eq!(
                    cancelled.load(Ordering::Acquire),
                    1,
                    "the handler sees cancellation before its future is destroyed"
                );
                assert_eq!(client.next_id, 3);
                assert!(cx.checkpoint().is_ok());
                client
                    .list_tools(&cx, &McpRequestCancellation::new(), None)
                    .await
                    .unwrap();
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_mrtr_round_bound_stops_before_an_extra_callback_or_request() {
        run(|cx| async move {
            let calls = Arc::new(AtomicUsize::new(0));
            let (mut client, mut peer) = connected(
                &cx,
                builder().reverse_request_handlers(roots_handler(&calls)),
                json!({}),
            )
            .await;
            let mut serving = cx
                .spawn(move |peer_cx| async move {
                    for round in 0..=MAX_MRTR_CONTINUATION_ROUNDS {
                        let id = i64::try_from(round).unwrap() + 2;
                        receive(&peer_cx, &mut peer, "tools/call", id).await;
                        peer.send_async(&peer_cx, &response(id, input(&format!("round-{round}"))))
                            .await
                            .unwrap();
                    }
                    let id = i64::try_from(MAX_MRTR_CONTINUATION_ROUNDS).unwrap() + 3;
                    receive(&peer_cx, &mut peer, "tools/list", id).await;
                    peer.send_async(&peer_cx, &response(id, tools()))
                        .await
                        .unwrap();
                    peer
                })
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            let error = client
                .call_tool(&cx, &cancellation, "interactive", json!({}))
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidParams);
            assert!(error.message.contains("continuation-round limit"));
            assert_eq!(calls.load(Ordering::Acquire), MAX_MRTR_CONTINUATION_ROUNDS);
            assert_eq!(
                client.next_id,
                i64::try_from(MAX_MRTR_CONTINUATION_ROUNDS).unwrap() + 3
            );
            client.list_tools(&cx, &cancellation, None).await.unwrap();
            let _peer = serving.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_mrtr_handlers_do_not_implicitly_continue_explicit_task_calls() {
        use crate::FinalToolCallOutcome;

        run(|cx| async move {
            let calls = Arc::new(AtomicUsize::new(0));
            let (mut client, mut peer) = connected(
                &cx,
                builder()
                    .reverse_request_handlers(roots_handler(&calls))
                    .with_tasks(),
                json!({"io.modelcontextprotocol/tasks":{}}),
            )
            .await;
            let mut serving = cx.spawn(move |peer_cx| async move {
                let request = receive(&peer_cx, &mut peer, "tools/call", 2).await;
                assert_eq!(
                    request.params.unwrap()["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"],
                    json!({"io.modelcontextprotocol/tasks":{}}),
                );
                peer.send_async(&peer_cx, &response(2, input("caller-owned-task-continuation")))
                    .await.unwrap();
                receive(&peer_cx, &mut peer, "tools/list", 3).await;
                peer.send_async(&peer_cx, &response(3, tools())).await.unwrap();
                peer
            }).unwrap();
            let cancellation = McpRequestCancellation::new();
            let FinalToolCallOutcome::InputRequired(input) = client
                .call_tool_final_outcome(&cx, &cancellation, "interactive-task", json!({}))
                .await
                .unwrap()
            else {
                panic!("explicit Tasks calls retain their manual continuation boundary");
            };
            assert_eq!(
                input.request_state(),
                Some("caller-owned-task-continuation")
            );
            assert_eq!(calls.load(Ordering::Acquire), 0);
            assert_eq!(client.next_id, 3);
            client.list_tools(&cx, &cancellation, None).await.unwrap();
            let _peer = serving.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_mrtr_ready_rounds_yield_but_pending_callbacks_still_require_a_timer() {
        run(|cx| async move {
            let caller = Cx::for_testing();
            assert!(caller.timer_driver().is_none());
            for stalled in [false, true] {
                let (mut client, mut peer) =
                    connected_with_capacity(&cx, explicit_builder(), json!({}), 82).await;
                for id in 100..180 {
                    peer.send_async(&cx, &response(id, json!({}))).await.unwrap();
                }
                peer.send_async(&cx, &response(2, input("first")))
                    .await
                    .unwrap();
                peer.send_async(&cx, &response(3, Verb::Tool.completed()))
                    .await
                    .unwrap();
                let token = McpRequestCancellation::new();
                let mut calls = 0;
                let mut operation = Box::pin(Verb::Tool.call_with_async_responder(
                    &caller,
                    &mut client,
                    &token,
                    Instant::now() + Duration::from_secs(5),
                    |_, input| {
                        calls += 1;
                        Box::pin(async move {
                            if stalled {
                                std::future::pending::<()>().await;
                            }
                            answer_roots(input)
                        })
                    },
                ));
                poll_fn(|task| {
                    assert!(operation.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                let result = operation.await;
                assert_eq!(calls, 1);
                assert_eq!(client.take_uncorrelated_responses().len(), 80);
                receive(&cx, &mut peer, "tools/call", 2).await;
                if stalled {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InternalError);
                    assert_eq!(
                        error.message,
                        "MRTR operation wait requires caller timer driver"
                    );
                    assert_eq!(client.next_id, 3);
                } else {
                    Verb::Tool.assert_completed(result.unwrap());
                    let retry = receive(&cx, &mut peer, "tools/call", 3).await;
                    let params = retry.params.unwrap();
                    assert_eq!(params["requestState"], "first");
                    assert_eq!(params["inputResponses"]["roots"], json!({"roots":[]}));
                    assert_eq!(client.next_id, 4);
                }
                assert!(!client.has_pending_protocol_work());
            }
        });
    }

    #[test]
    fn memory_async_mrtr_all_verbs_preserve_caller_and_exact_results() {
        fn assert_send<T: Send>(_: T) {}

        run(|cx| async move {
            for verb in [Verb::Tool, Verb::Resource, Verb::Prompt] {
                let installed_calls = Arc::new(AtomicUsize::new(0));
                let (mut client, mut peer) = connected(
                    &cx,
                    explicit_builder().reverse_request_handlers(roots_handler(&installed_calls)),
                    json!({}),
                )
                .await;
                let cancellation = McpRequestCancellation::new();
                assert_send(client.call_tool_with_async_mrtr_retry(
                    &cx,
                    &cancellation,
                    Instant::now() + Duration::from_secs(5),
                    "interactive",
                    json!({}),
                    |_, input| Box::pin(async move { answer_roots(input) }),
                ));
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        let original = receive(&peer_cx, &mut peer, verb.method(), 2)
                            .await
                            .params
                            .unwrap();
                        for (key, value) in verb.original().as_object().unwrap() {
                            assert_eq!(&original[key], value);
                        }
                        for (id, challenge) in [
                            (2, input("first-async-state")),
                            (
                                3,
                                json!({
                                    "resultType":"input_required",
                                    "requestState":"state-only-async",
                                }),
                            ),
                        ] {
                            peer.send_async(&peer_cx, &response(id, challenge.clone()))
                                .await
                                .unwrap();
                            let mut retry = receive(&peer_cx, &mut peer, verb.method(), id + 1)
                                .await
                                .params
                                .unwrap();
                            assert_eq!(retry.get("requestState"), challenge.get("requestState"));
                            let answers = retry.as_object_mut().unwrap().remove("inputResponses");
                            if id == 2 {
                                assert_eq!(answers, Some(json!({"roots":{"roots":[]}})));
                            } else {
                                assert!(answers.is_none());
                            }
                            retry.as_object_mut().unwrap().remove("requestState");
                            assert_eq!(retry, original);
                        }
                        let mut complete = verb.completed();
                        if matches!(verb, Verb::Resource) {
                            complete["ttlMs"] = json!(60_000);
                        }
                        peer.send_async(&peer_cx, &response(4, complete))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let pending_polls = Arc::new(AtomicUsize::new(0));
                let observed_calls = Arc::clone(&calls);
                let observed_pending = Arc::clone(&pending_polls);
                let expected_task = cx.task_id();
                let expected_region = cx.region_id();
                let result = verb
                    .call_with_async_responder(
                        &cx,
                        &mut client,
                        &cancellation,
                        Instant::now() + Duration::from_secs(5),
                        move |caller, input| {
                            let observed_calls = Arc::clone(&observed_calls);
                            let observed_pending = Arc::clone(&observed_pending);
                            Box::pin(async move {
                                assert_eq!(caller.task_id(), expected_task);
                                assert_eq!(caller.region_id(), expected_region);
                                assert_eq!(Cx::current().unwrap().task_id(), expected_task);
                                assert!(caller.blocking_pool_handle().is_none());
                                observed_calls.fetch_add(1, Ordering::AcqRel);
                                let mut yielded = false;
                                poll_fn(|task| {
                                    assert_eq!(Cx::current().unwrap().task_id(), expected_task);
                                    if yielded {
                                        Poll::Ready(())
                                    } else {
                                        yielded = true;
                                        observed_pending.fetch_add(1, Ordering::AcqRel);
                                        task.waker().wake_by_ref();
                                        Poll::Pending
                                    }
                                })
                                .await;
                                // These borrowed inputs remain usable after a
                                // real suspension on the operation's own caller.
                                assert_eq!(caller.region_id(), expected_region);
                                answer_roots(input)
                            })
                        },
                    )
                    .await
                    .unwrap();
                verb.assert_completed(result);
                assert_eq!(calls.load(Ordering::Acquire), 2);
                assert_eq!(pending_polls.load(Ordering::Acquire), 2);
                assert_eq!(installed_calls.load(Ordering::Acquire), 0);
                assert_eq!(client.next_id, 5);
                assert_eq!(client.final_result_cache_stats().fills, 0);
                assert!(client.take_cancellation_events().is_empty());
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_async_mrtr_pending_cancel_deadline_or_drop_publishes_no_continuation() {
        #[derive(Clone, Copy)]
        enum Stop {
            Cancel,
            Deadline,
            Drop,
        }

        struct ResponderDrop(Arc<AtomicUsize>);

        impl Drop for ResponderDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        run(|cx| async move {
            for stop in [Stop::Cancel, Stop::Deadline, Stop::Drop] {
                let (mut client, mut peer) = connected(&cx, explicit_builder(), json!({})).await;
                peer.send_async(&cx, &response(2, input("never-continued")))
                    .await
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                let started = Arc::new(AtomicUsize::new(0));
                let dropped = Arc::new(AtomicUsize::new(0));
                let observed_started = Arc::clone(&started);
                let observed_dropped = Arc::clone(&dropped);
                {
                    let mut waiting = pin!(client.call_tool_with_async_mrtr_retry(
                        &cx,
                        &cancellation,
                        Instant::now() + Duration::from_secs(1),
                        "interactive",
                        json!({}),
                        move |caller, _| {
                            let started = Arc::clone(&observed_started);
                            let guard = ResponderDrop(Arc::clone(&observed_dropped));
                            Box::pin(async move {
                                let _guard = guard;
                                assert!(caller.blocking_pool_handle().is_none());
                                started.fetch_add(1, Ordering::AcqRel);
                                std::future::pending::<McpResult<MrtrInputResponses>>().await
                            })
                        },
                    ));
                    poll_fn(|task| {
                        assert!(waiting.as_mut().poll(task).is_pending());
                        if started.load(Ordering::Acquire) == 1 {
                            Poll::Ready(())
                        } else {
                            task.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                    receive(&cx, &mut peer, "tools/call", 2).await;
                    match stop {
                        Stop::Cancel => {
                            cancellation.cancel();
                            assert_eq!(
                                waiting.await.unwrap_err().code,
                                McpErrorCode::RequestCancelled,
                            );
                        }
                        Stop::Deadline => {
                            assert!(waiting.await.unwrap_err().message.contains("deadline"));
                        }
                        Stop::Drop => {}
                    }
                }
                assert_eq!(started.load(Ordering::Acquire), 1);
                assert_eq!(dropped.load(Ordering::Acquire), 1);
                assert_eq!(client.next_id, 3);
                assert!(cx.checkpoint().is_ok());
                assert!(client.take_cancellation_events().is_empty());
                // The original RPC completed with input_required. A callback
                // cancellation must not send cancellation for a retired RPC,
                // allocate a continuation ID, or poison the live connection.
                peer.send_async(&cx, &response(3, tools())).await.unwrap();
                client
                    .list_tools(&cx, &McpRequestCancellation::new(), None)
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", 3).await;
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_async_mrtr_rejected_maps_or_capabilities_have_no_continuation() {
        #[derive(Clone, Copy)]
        enum Invalid {
            MissingKey,
            WrongKey,
            Unadvertised,
        }

        run(|cx| async move {
            for invalid in [
                Invalid::MissingKey,
                Invalid::WrongKey,
                Invalid::Unadvertised,
            ] {
                let (mut client, mut peer) = connected(&cx, explicit_builder(), json!({})).await;
                let mut challenge = input("not-replayed");
                if matches!(invalid, Invalid::Unadvertised) {
                    challenge["inputRequests"]["undeclared"] = json!({
                        "method":"elicitation/create",
                        "params":{
                            "mode":"form",
                            "message":"Approve",
                            "requestedSchema":{"type":"object","properties":{}},
                        },
                    });
                }
                let mut serving = cx
                    .spawn(move |peer_cx| async move {
                        receive(&peer_cx, &mut peer, "tools/call", 2).await;
                        peer.send_async(&peer_cx, &response(2, challenge))
                            .await
                            .unwrap();
                        receive(&peer_cx, &mut peer, "tools/list", 3).await;
                        peer.send_async(&peer_cx, &response(3, tools()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&calls);
                let error = client
                    .call_tool_with_async_mrtr_retry(
                        &cx,
                        &McpRequestCancellation::new(),
                        Instant::now() + Duration::from_secs(5),
                        "interactive",
                        json!({}),
                        move |_, _| {
                            observed.fetch_add(1, Ordering::AcqRel);
                            Box::pin(async move {
                                let mut yielded = false;
                                poll_fn(|task| {
                                    if yielded {
                                        Poll::Ready(())
                                    } else {
                                        yielded = true;
                                        task.waker().wake_by_ref();
                                        Poll::Pending
                                    }
                                })
                                .await;
                                match invalid {
                                    Invalid::MissingKey | Invalid::Unadvertised => {
                                        Ok(MrtrInputResponses::new())
                                    }
                                    Invalid::WrongKey => Ok(MrtrInputResponses::from([(
                                        "unrequested".to_owned(),
                                        json!({"roots":[]}),
                                    )])),
                                }
                            })
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.code,
                    if matches!(invalid, Invalid::Unadvertised) {
                        McpErrorCode::InvalidRequest
                    } else {
                        McpErrorCode::InvalidParams
                    },
                );
                assert_eq!(
                    calls.load(Ordering::Acquire),
                    usize::from(!matches!(invalid, Invalid::Unadvertised)),
                );
                assert_eq!(client.next_id, 3);
                assert!(client.take_cancellation_events().is_empty());
                client
                    .list_tools(&cx, &McpRequestCancellation::new(), None)
                    .await
                    .unwrap();
                let _peer = serving.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }
}
