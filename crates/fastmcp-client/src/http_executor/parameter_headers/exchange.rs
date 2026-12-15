//! Reviewed parameter headers across one bounded, cancellable tool exchange.

use std::time::Duration;

use asupersync::Cx;
use fastmcp_core::{McpError, McpRequestCancellation};
use fastmcp_protocol::http_headers::ParameterHeaderBinding;
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::{CoreResult, FINAL_CLIENT_CAPABILITIES_META_KEY};
use serde_json::{Value, json};

use super::{ReviewedToolHeaders, ToolHeaderDispatchError};
use crate::{
    ClientHttpConnectionError, CoreMethod, HttpClient, HttpClientError,
    MAX_MRTR_CONTINUATION_ROUNDS, MAX_MRTR_TOTAL_INPUT_RESPONSES, ModernHttpClientError,
    mrtr_input_required_for_method, mrtr_retry_parameters, wait_for_http_operation,
};

fn header_error(error: ToolHeaderDispatchError) -> HttpClientError {
    HttpClientError::Connection(ClientHttpConnectionError::Modern(
        ModernHttpClientError::ParameterHeaders(error),
    ))
}

fn checkpoint(
    cx: &Cx,
    cancellation: Option<&McpRequestCancellation>,
) -> Result<(), HttpClientError> {
    if cx.checkpoint().is_err()
        || cancellation.is_some_and(McpRequestCancellation::is_cancel_requested)
    {
        return Err(McpError::request_cancelled().into());
    }
    Ok(())
}

impl ReviewedToolHeaders {
    /// Reviews a replacement schema without changing the approved endpoint or
    /// tool identity. Every new binding requires fresh approval, even when its
    /// spelling has not changed. A refusal leaves this original plan untouched.
    ///
    /// An explicit numeric-loopback HTTP approval stays loopback-only; an HTTPS
    /// approval cannot turn into cleartext. No invocation data is retained.
    pub fn re_review(
        &self,
        schema: Value,
        review: impl FnMut(&ParameterHeaderBinding) -> bool,
    ) -> Result<Self, ToolHeaderDispatchError> {
        if self.resource().scheme() == "http" {
            Self::new_for_loopback_http(self.resource().clone(), self.tool_name(), schema, review)
        } else {
            Self::new(self.resource().clone(), self.tool_name(), schema, review)
        }
    }
}

impl HttpClient {
    /// Calls the reviewed tool and follows installed modern reverse handlers.
    ///
    /// Unlike the one-round `call_tool_with_parameter_headers` API, this method
    /// composes parameter mirrors with MRTR. Every initial/continuation request
    /// gets a fresh ID and projects its headers from its own immutable body.
    /// Original arguments survive every continuation; only the shared admitted
    /// MRTR helper constructs `inputResponses` and carries peer request state.
    /// With no installed reverse handlers, `input_required` is returned intact.
    ///
    /// Exactly one correlated, canonical HTTP 400 HeaderMismatch refusal may
    /// refresh the tool schema and retry, across the ENTIRE logical exchange.
    /// Refresh bypasses the tools cache and admits the complete catalog under
    /// shared page/item/byte/cursor/time bounds, including at most 64 pages.
    /// Cache scope and local generation must remain unchanged, and tool names
    /// must be unique, before any binding is re-reviewed. Review preserves the
    /// approved HTTPS/loopback boundary.
    /// Other errors and a second refusal are never replayed. A changed schema
    /// does not replace the caller's plan; the owner still owns catalog policy.
    ///
    /// The client's absolute timeout bounds the whole exchange, including
    /// catalog refresh and reverse handlers, rather than restarting each round.
    /// The cumulative input-response and configured sampling token limits
    /// survive catalog refresh. A round that exceeds either limit is rejected
    /// before invoking any of its handlers.
    pub async fn call_tool_with_reviewed_headers(
        &mut self,
        cx: &Cx,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &dyn Fn(&ParameterHeaderBinding) -> bool,
    ) -> Result<CoreResult, HttpClientError> {
        self.bounded_reviewed_tool_call(cx, None, arguments, reviewed, review)
            .await
    }

    /// The reviewed, multi-round call with a caller-owned cancellation domain.
    /// Cancellation is checked before each request, during catalog refresh and
    /// in reverse-handler processing. It never authorizes an unreviewed retry.
    pub async fn call_tool_with_reviewed_headers_and_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &dyn Fn(&ParameterHeaderBinding) -> bool,
    ) -> Result<CoreResult, HttpClientError> {
        self.bounded_reviewed_tool_call(cx, Some(cancellation), arguments, reviewed, review)
            .await
    }

    pub(crate) async fn call_tool_with_reviewed_headers_and_cancellation_sync(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &(dyn Fn(&ParameterHeaderBinding) -> bool + Send + Sync),
    ) -> Result<CoreResult, HttpClientError> {
        self.bounded_reviewed_tool_call(cx, Some(cancellation), arguments, reviewed, review)
            .await
    }

    async fn bounded_reviewed_tool_call<R: Fn(&ParameterHeaderBinding) -> bool + ?Sized>(
        &mut self,
        cx: &Cx,
        cancellation: Option<&McpRequestCancellation>,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &R,
    ) -> Result<CoreResult, HttpClientError> {
        checkpoint(cx, cancellation)?;
        if self.selected_protocol_era() != ProtocolEra::Modern2026 {
            return Err(header_error(ToolHeaderDispatchError::OperationMismatch));
        }
        if self.protocol_plan().modern_post_target() != Some(reviewed.resource().as_str()) {
            return Err(header_error(ToolHeaderDispatchError::TargetMismatch));
        }
        let now = cx.now();
        let timeout = self.request_timeout_policy.absolute_timeout();
        let remaining = cx.budget().deadline.map_or(timeout, |deadline| {
            timeout.min(Duration::from_nanos(deadline.duration_since(now)))
        });
        let deadline =
            now.saturating_add_nanos(u64::try_from(remaining.as_nanos()).unwrap_or(u64::MAX));
        wait_for_http_operation(
            cx,
            cancellation,
            deadline,
            "Reviewed tool call absolute timeout exceeded",
            self.drive_reviewed_tool_call(cx, cancellation, arguments, reviewed, review),
        )
        .await
    }

    async fn drive_reviewed_tool_call<R: Fn(&ParameterHeaderBinding) -> bool + ?Sized>(
        &mut self,
        cx: &Cx,
        cancellation: Option<&McpRequestCancellation>,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &R,
    ) -> Result<CoreResult, HttpClientError> {
        let handlers = self
            .connection
            .modern_reverse_request_handlers()
            .filter(|handlers| handlers.has_modern_handlers())
            .cloned();
        let original = self.core_request_parameters(
            &json!({"name":reviewed.tool_name(), "arguments":arguments}),
        )?;
        let capabilities = original["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY].clone();
        let mut parameters = original.clone();
        let mut refreshed = None;
        let mut repair_used = false;
        let mut rounds = 0;
        let mut remaining_input_responses = MAX_MRTR_TOTAL_INPUT_RESPONSES;
        let mut requested_tokens = 0;
        loop {
            checkpoint(cx, cancellation)?;
            let result = self
                .request_final_core_with_optional_cancellation(
                    cx,
                    cancellation,
                    CoreMethod::OrdinaryToolCall,
                    parameters.clone(),
                    Some(refreshed.as_ref().unwrap_or(reviewed)),
                )
                .await;
            let result = match result {
                Err(HttpClientError::Connection(
                    ClientHttpConnectionError::ParameterHeaderMismatch { .. },
                )) if !repair_used => {
                    repair_used = true;
                    refreshed = Some(
                        self.refreshed_parameter_headers(cx, cancellation, reviewed, review)
                            .await?,
                    );
                    continue;
                }
                result => result?,
            };
            checkpoint(cx, cancellation)?;
            let Some(input_required) = mrtr_input_required_for_method("tools/call", &result) else {
                return Ok(result);
            };
            let Some(handlers) = handlers.as_ref() else {
                return Ok(result);
            };
            if rounds >= MAX_MRTR_CONTINUATION_ROUNDS {
                return Err(
                    McpError::invalid_request("MRTR continuation-round limit exceeded").into(),
                );
            }
            rounds += 1;
            // Automatic continuation resolves every requested input or sends
            // no retry. Charge the whole round before invoking any resolver,
            // including after a schema repair, so an over-budget peer cannot
            // trigger callback effects and then be refused only at send time.
            let requested_inputs = input_required
                .input_requests()
                .map_or(0, |requests| requests.members().len());
            remaining_input_responses = remaining_input_responses
                .checked_sub(requested_inputs)
                .ok_or_else(|| {
                    McpError::invalid_params("MRTR total input-response limit exceeded")
                })?;
            let responses = handlers
                .respond_to_input_required_async(
                    cx,
                    &capabilities,
                    input_required,
                    &mut requested_tokens,
                    || {
                        if cancellation.is_some_and(McpRequestCancellation::is_cancel_requested) {
                            return Err(McpError::request_cancelled());
                        }
                        cx.checkpoint().map_err(|_| McpError::request_cancelled())
                    },
                )
                .await?;
            parameters = mrtr_retry_parameters(original.clone(), input_required, responses)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashSet, VecDeque};
    use std::future::{Future, poll_fn};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    use asupersync::runtime::RuntimeBuilder;
    use asupersync::time::{TimerDriverHandle, VirtualClock};
    use fastmcp_core::{CanonicalHttpUrl, McpErrorCode};
    use fastmcp_protocol::{
        ClientCapabilities, DiscoveryCacheHints, FinalCoreResult, HEADER_MISMATCH_ERROR_CODE,
        HEADER_MISMATCH_MESSAGE, ServerBehavior, ServerBehaviorRegistry,
        ServerDiscoverCapabilities, ServerDiscoverResult, ServerInfo,
    };

    use super::*;
    use crate::{
        ClientBuilder, ClientProtocolPlan, MAX_PAGINATION_CURSOR_BYTES,
        PAGINATION_BYTE_LIMIT_ERROR, PAGINATION_CURSOR_LIMIT_ERROR, PAGINATION_DEADLINE_ERROR,
        PAGINATION_ITEM_LIMIT_ERROR, PAGINATION_PAGE_LIMIT_ERROR, PaginationBudget,
        PaginationLimits, ProtocolPolicy, ReverseRequestHandlers,
    };

    fn schema(field: &str) -> Value {
        json!({"type":"object","properties":{
            "region":{"type":"string","x-mcp-header":field}
        }})
    }

    #[test]
    fn re_review_retains_endpoint_and_identity_and_requires_fresh_consent() {
        for target in ["https://tools.example/mcp", "http://127.0.0.1:8123/mcp"] {
            let resource = CanonicalHttpUrl::parse(target).unwrap();
            let original = if resource.scheme() == "http" {
                ReviewedToolHeaders::new_for_loopback_http(
                    resource,
                    "lookup",
                    schema("Old"),
                    |_| true,
                )
            } else {
                ReviewedToolHeaders::new(resource, "lookup", schema("Old"), |_| true)
            }
            .unwrap();
            let mut count = 0;
            let updated = original
                .re_review(schema("New"), |_| {
                    count += 1;
                    true
                })
                .unwrap();
            assert_eq!(count, 1);
            assert_eq!(updated.resource(), original.resource());
            assert_eq!(updated.tool_name(), "lookup");
            assert_eq!(updated.bindings()[0].header_name(), "Mcp-Param-New");
            assert!(matches!(
                original.re_review(schema("New"), |_| false),
                Err(ToolHeaderDispatchError::DisclosureDenied)
            ));
            assert_eq!(original.bindings()[0].header_name(), "Mcp-Param-Old");
        }
    }

    #[derive(Clone)]
    struct Captured {
        headers: String,
        body: Value,
    }

    struct Reply {
        method: &'static str,
        status: u16,
        payload: Result<Value, Value>,
        wrong_id: bool,
        list_changed: bool,
    }

    fn result(method: &'static str, payload: Value) -> Reply {
        Reply {
            method,
            status: 200,
            payload: Ok(payload),
            wrong_id: false,
            list_changed: false,
        }
    }

    fn mismatch() -> Reply {
        Reply {
            method: "tools/call",
            status: 400,
            payload: Err(json!({
                "code":HEADER_MISMATCH_ERROR_CODE,
                "message":HEADER_MISMATCH_MESSAGE
            })),
            wrong_id: false,
            list_changed: false,
        }
    }

    fn catalog() -> Reply {
        let mut page = catalog_page(
            "private",
            None,
            json!([{"name":"lookup", "inputSchema":schema("Region")}]),
        );
        page.payload.as_mut().unwrap()["ttlMs"] = json!(0);
        page
    }

    fn catalog_page(scope: &str, cursor: Option<&str>, tools: Value) -> Reply {
        let mut payload = json!({
            "resultType":"complete", "ttlMs":60_000, "cacheScope":scope,
            "tools":tools
        });
        if let Some(cursor) = cursor {
            payload["nextCursor"] = json!(cursor);
        }
        result("tools/list", payload)
    }

    fn input_required() -> Reply {
        result(
            "tools/call",
            json!({
                "resultType":"input_required", "requestState":"opaque-state",
                "inputRequests":{"roots":{"method":"roots/list"}}
            }),
        )
    }

    fn input_required_with_roots(prefix: &str, count: usize) -> Reply {
        let inputs: serde_json::Map<_, _> = (0..count)
            .map(|index| (format!("{prefix}-{index}"), json!({"method":"roots/list"})))
            .collect();
        result(
            "tools/call",
            json!({
                "resultType":"input_required", "requestState":"opaque-state",
                "inputRequests":inputs
            }),
        )
    }

    fn complete() -> Reply {
        result(
            "tools/call",
            json!({
                "resultType":"complete", "content":[{"type":"text","text":"done"}],
                "isError":false
            }),
        )
    }

    fn read_request(stream: &mut TcpStream) -> Captured {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 64 * 1024, "test request head exceeded bound");
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            bytes.push(byte[0]);
        }
        let headers = String::from_utf8(bytes).unwrap();
        let length: usize = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .expect("native JSON request supplies content length")
            .1
            .trim()
            .parse()
            .unwrap();
        assert!(length <= 1024 * 1024);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        Captured {
            headers,
            body: serde_json::from_slice(&body).unwrap(),
        }
    }

    struct Peer {
        endpoint: CanonicalHttpUrl,
        captured: Arc<Mutex<Vec<Captured>>>,
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl Peer {
        fn start(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint =
                CanonicalHttpUrl::parse(&format!("http://{}/mcp", listener.local_addr().unwrap()))
                    .unwrap();
            listener.set_nonblocking(true).unwrap();
            let captured = Arc::new(Mutex::new(Vec::new()));
            let worker_captured = captured.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = stop.clone();
            let capabilities = ServerDiscoverCapabilities::from_registry(
                &ServerBehaviorRegistry::from_behaviors([ServerBehavior::ToolsList]),
                std::collections::BTreeMap::new(),
            )
            .unwrap();
            let discovery = ServerDiscoverResult::new(
                capabilities,
                ServerInfo {
                    name: "reviewed-header-peer".into(),
                    version: "1".into(),
                },
                None,
                DiscoveryCacheHints::private_ttl_ms(0),
            );
            let mut replies: VecDeque<_> = replies.into();
            replies.push_front(result(
                "server/discover",
                serde_json::to_value(discovery).unwrap(),
            ));
            let join = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(15);
                while !worker_stop.load(Ordering::SeqCst) {
                    assert!(Instant::now() < deadline, "test peer exceeded its deadline");
                    let (mut stream, _) = match listener.accept() {
                        Ok(stream) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        Err(error) => panic!("accept failed: {error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let request = read_request(&mut stream);
                    let reply = replies.pop_front().unwrap_or_else(|| Reply {
                        method: "unexpected",
                        status: 500,
                        payload: Err(json!({"code":-32603,"message":"unexpected extra request"})),
                        wrong_id: false,
                        list_changed: false,
                    });
                    // Keep accepting unexpected traffic so a forbidden retry
                    // is captured, rather than hidden by a closed listener.
                    if reply.method != "unexpected" {
                        assert_eq!(request.body["method"], reply.method);
                    }
                    let id = if reply.wrong_id {
                        json!("uncorrelated")
                    } else {
                        request.body["id"].clone()
                    };
                    worker_captured.lock().unwrap().push(request);
                    let envelope = match reply.payload {
                        Ok(payload) => json!({"jsonrpc":"2.0","id":id,"result":payload}),
                        Err(error) => json!({"jsonrpc":"2.0","id":id,"error":error}),
                    };
                    let (content_type, body) = if reply.list_changed {
                        (
                            "text/event-stream",
                            format!(
                                "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}}\n\ndata: {envelope}\n\n"
                            )
                            .into_bytes(),
                        )
                    } else {
                        ("application/json", serde_json::to_vec(&envelope).unwrap())
                    };
                    write!(stream,
                        "HTTP/1.1 {} Test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply.status, body.len(),
                    ).unwrap();
                    stream.write_all(&body).unwrap();
                }
                assert!(replies.is_empty(), "client omitted an expected exchange");
            });
            Self {
                endpoint,
                captured,
                stop,
                join: Some(join),
            }
        }

        fn finish(mut self) -> Vec<Captured> {
            self.stop.store(true, Ordering::SeqCst);
            self.join.take().unwrap().join().unwrap();
            self.captured.lock().unwrap().clone()
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    async fn connect_client(peer: &Peer, cx: &Cx, handlers: ReverseRequestHandlers) -> HttpClient {
        let plan = ClientProtocolPlan::http(
            ProtocolPolicy::ModernOnly,
            Some(peer.endpoint.clone()),
            None,
            None,
            "test-anonymous".into(),
            "test-local".into(),
            "native-http".into(),
            0,
            0,
            0,
        )
        .unwrap();
        let capabilities: ClientCapabilities = serde_json::from_value(json!({"roots":{}})).unwrap();
        ClientBuilder::new()
            .protocol_plan(plan)
            .capabilities(capabilities)
            .reverse_request_handlers(handlers)
            .connect_http_client_with_cx(cx)
            .await
            .unwrap()
    }

    fn exercise(
        replies: Vec<Reply>,
        with_handlers: bool,
        deny_review: bool,
        pre_cancel: bool,
    ) -> (Result<CoreResult, HttpClientError>, Vec<Captured>, usize) {
        let callback_count = Arc::new(AtomicUsize::new(0));
        let observed_count = callback_count.clone();
        let handlers = if with_handlers {
            ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
                callback_count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
            })
        } else {
            ReverseRequestHandlers::new()
        };
        let (outcome, captured) =
            exercise_with_handlers(replies, handlers, deny_review, pre_cancel);
        (outcome, captured, observed_count.load(Ordering::SeqCst))
    }

    fn exercise_with_handlers(
        replies: Vec<Reply>,
        handlers: ReverseRequestHandlers,
        deny_review: bool,
        pre_cancel: bool,
    ) -> (Result<CoreResult, HttpClientError>, Vec<Captured>) {
        let peer = Peer::start(replies);
        let reviewed = ReviewedToolHeaders::new_for_loopback_http(
            peer.endpoint.clone(),
            "lookup",
            schema("OldRegion"),
            |_| true,
        )
        .unwrap();
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .blocking_threads(0, 2)
            .build()
            .unwrap();
        let outcome = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = connect_client(&peer, &cx, handlers).await;
            let arguments = json!({"region":"east","bodyOnly":"private"});
            if pre_cancel {
                let cancelled = Cx::for_testing();
                cancelled.set_cancel_requested(true);
                client
                    .call_tool_with_reviewed_headers_and_cancellation(
                        &cancelled,
                        &McpRequestCancellation::new(),
                        arguments,
                        &reviewed,
                        &|_| !deny_review,
                    )
                    .await
            } else {
                client
                    .call_tool_with_reviewed_headers(&cx, arguments, &reviewed, &|_| !deny_review)
                    .await
            }
        });
        (outcome, peer.finish())
    }

    fn mirrored(request: &Captured, field: &str) -> Option<String> {
        request
            .headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, value)| value.trim().to_owned())
    }

    fn exercise_catalog_repair(
        replies: Vec<Reply>,
        follow_inputs: bool,
        expected_pages: usize,
    ) -> (Result<CoreResult, HttpClientError>, Vec<Captured>, usize) {
        let peer = Peer::start(replies);
        let reviewed = ReviewedToolHeaders::new_for_loopback_http(
            peer.endpoint.clone(),
            "lookup",
            schema("OldRegion"),
            |_| true,
        )
        .unwrap();
        let reviews = AtomicUsize::new(0);
        let runtime = RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .blocking_threads(0, 2)
            .build()
            .unwrap();
        let outcome = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let handlers = ReverseRequestHandlers::new().with_modern_roots_list(|_, _, _| {
                Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
            });
            let mut client = connect_client(&peer, &cx, handlers).await;
            let review = |binding: &ParameterHeaderBinding| {
                assert_eq!(binding.header_name(), "Mcp-Param-Region");
                assert_eq!(
                    peer.captured
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|request| request.body["method"] == "tools/list")
                        .count(),
                    expected_pages,
                    "review must wait for the complete catalog"
                );
                reviews.fetch_add(1, Ordering::SeqCst);
                true
            };
            let arguments = json!({"region":"east","bodyOnly":"private"});
            let outcome = if follow_inputs {
                client
                    .call_tool_with_reviewed_headers(&cx, arguments, &reviewed, &review)
                    .await
            } else {
                client
                    .call_tool_with_parameter_headers(&cx, "lookup", arguments, &reviewed, &review)
                    .await
            };
            assert_eq!(client.final_result_cache_stats().hits, 0);
            outcome
        });
        assert_eq!(reviewed.bindings()[0].header_name(), "Mcp-Param-OldRegion");
        assert_eq!(reviewed.resource(), &peer.endpoint);
        assert_eq!(reviewed.tool_name(), "lookup");
        (outcome, peer.finish(), reviews.load(Ordering::SeqCst))
    }

    #[test]
    fn live_loopback_parameter_header_refresh_admits_complete_catalog_in_both_apis() {
        for follow_inputs in [false, true] {
            for scope in ["private", "public"] {
                let mut replies = vec![
                    mismatch(),
                    catalog_page(
                        scope,
                        Some(""),
                        json!([{"name":"lookup", "inputSchema":schema("Region")}]),
                    ),
                    catalog_page(scope, Some(""), json!([])),
                    catalog_page(
                        scope,
                        None,
                        json!([{"name":"sibling", "inputSchema":{"type":"object"}}]),
                    ),
                ];
                if follow_inputs {
                    replies.push(input_required());
                }
                replies.push(complete());
                let (outcome, captured, reviews) =
                    exercise_catalog_repair(replies, follow_inputs, 3);
                assert!(matches!(
                    outcome,
                    Ok(CoreResult::Final(FinalCoreResult::ToolsCall { .. }))
                ));
                assert_eq!(reviews, 1);
                let pages: Vec<_> = captured
                    .iter()
                    .filter(|request| request.body["method"] == "tools/list")
                    .collect();
                assert_eq!(pages.len(), 3);
                assert!(pages[0].body["params"].get("cursor").is_none());
                for page in &pages[1..] {
                    assert_eq!(page.body["params"]["cursor"], "");
                }
                let calls: Vec<_> = captured
                    .iter()
                    .filter(|request| request.body["method"] == "tools/call")
                    .collect();
                assert_eq!(calls.len(), 2 + usize::from(follow_inputs));
                assert_eq!(
                    mirrored(calls[0], "Mcp-Param-OldRegion").as_deref(),
                    Some("east")
                );
                assert_eq!(mirrored(calls[0], "Mcp-Param-Region"), None);
                for call in &calls[1..] {
                    assert_eq!(mirrored(call, "Mcp-Param-Region").as_deref(), Some("east"));
                    assert_eq!(mirrored(call, "Mcp-Param-OldRegion"), None);
                    assert_eq!(
                        call.body["params"]["arguments"],
                        json!({"region":"east","bodyOnly":"private"})
                    );
                }
                if follow_inputs {
                    assert_eq!(
                        calls[2].body["params"]["inputResponses"]["roots"]["roots"],
                        json!([])
                    );
                }
                let ids: HashSet<_> = captured
                    .iter()
                    .map(|request| request.body["id"].to_string())
                    .collect();
                assert_eq!(ids.len(), captured.len());
            }
        }
    }

    #[test]
    fn live_loopback_parameter_header_refresh_rejects_catalog_changes_before_review_in_both_apis() {
        for follow_inputs in [false, true] {
            for change in [
                "scope",
                "generation",
                "selected_duplicate",
                "sibling_duplicate",
            ] {
                let name = match change {
                    "selected_duplicate" => "lookup",
                    "sibling_duplicate" => "sibling",
                    _ => "tail",
                };
                let mut tail = catalog_page(
                    if change == "scope" {
                        "public"
                    } else {
                        "private"
                    },
                    None,
                    json!([{"name":name, "inputSchema":schema("Unreviewed")}]),
                );
                tail.list_changed = change == "generation";
                let (outcome, captured, reviews) = exercise_catalog_repair(
                    vec![
                        mismatch(),
                        catalog_page(
                            "private",
                            Some("tail"),
                            json!([
                                {"name":"lookup", "inputSchema":schema("Region")},
                                {"name":"sibling", "inputSchema":{"type":"object"}}
                            ]),
                        ),
                        tail,
                    ],
                    follow_inputs,
                    2,
                );
                let Err(HttpClientError::CoreResult(error)) = outcome else {
                    panic!("{change} must reject catalog admission");
                };
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert_eq!(
                    error.message,
                    if change.ends_with("duplicate") {
                        "Parameter-header refresh catalog contains duplicate tool names"
                    } else {
                        "Parameter-header refresh catalog changed during pagination"
                    }
                );
                assert_eq!(reviews, 0, "{change} must not reach disclosure review");
                assert_eq!(captured.len(), 4);
                assert_eq!(captured[1].body["method"], "tools/call");
                assert_eq!(
                    mirrored(&captured[1], "Mcp-Param-OldRegion").as_deref(),
                    Some("east")
                );
                for request in &captured[2..] {
                    assert_eq!(request.body["method"], "tools/list");
                    assert_eq!(mirrored(request, "Mcp-Param-Region"), None);
                }
            }
        }
    }

    #[test]
    fn live_loopback_parameter_header_refresh_bounds_pages_and_cursors_in_both_apis() {
        for follow_inputs in [false, true] {
            for bound in ["pages", "cursor"] {
                let cursor = if bound == "cursor" {
                    "x".repeat(MAX_PAGINATION_CURSOR_BYTES + 1)
                } else {
                    "repeated".to_owned()
                };
                let expected_pages = if bound == "pages" { 64 } else { 1 };
                let mut replies = vec![
                    mismatch(),
                    catalog_page(
                        "private",
                        Some(&cursor),
                        json!([{"name":"lookup", "inputSchema":schema("Region")}]),
                    ),
                ];
                for _ in 1..expected_pages {
                    replies.push(catalog_page("private", Some(&cursor), json!([])));
                }
                let (outcome, captured, reviews) =
                    exercise_catalog_repair(replies, follow_inputs, expected_pages);
                let Err(HttpClientError::CoreResult(error)) = outcome else {
                    panic!("{bound} limit must reject the complete catalog");
                };
                assert_eq!(
                    error.message,
                    if bound == "pages" {
                        PAGINATION_PAGE_LIMIT_ERROR
                    } else {
                        PAGINATION_CURSOR_LIMIT_ERROR
                    }
                );
                assert_eq!(reviews, 0);
                assert_eq!(captured.len(), expected_pages + 2);
                assert_eq!(
                    captured
                        .iter()
                        .filter(|request| request.body["method"] == "tools/call")
                        .count(),
                    1,
                    "a bounded refresh sends no tool retry"
                );
            }
        }
    }

    #[test]
    fn live_loopback_parameter_header_refresh_shares_item_byte_and_deadline_budgets() {
        for bound in ["admitted", "items", "bytes", "deadline"] {
            let mut first = catalog_page(
                "private",
                Some("tail"),
                json!([{"name":"lookup", "inputSchema":schema("Region")}]),
            );
            let mut tail = catalog_page(
                "private",
                None,
                json!([{"name":"sibling", "inputSchema":{"type":"object"}}]),
            );
            first.payload.as_mut().unwrap()["ttlMs"] = json!(0);
            let tail_payload = tail.payload.as_mut().unwrap();
            tail_payload["ttlMs"] = json!(0);
            // Open result members count too; neither page alone exhausts the
            // byte limit, while their combined payload must be rejected.
            tail_payload["vendorLarge"] = json!("x".repeat(350));
            let first_bytes = first.payload.as_ref().unwrap().to_string().len();
            let tail_bytes = tail.payload.as_ref().unwrap().to_string().len();
            assert!(first_bytes <= 512 && tail_bytes <= 512);
            assert!(first_bytes + tail_bytes > 512);
            let expected_pages = if bound == "deadline" { 0 } else { 2 };
            let peer = Peer::start(if bound == "deadline" {
                Vec::new()
            } else {
                vec![first, tail]
            });
            let reviewed = ReviewedToolHeaders::new_for_loopback_http(
                peer.endpoint.clone(),
                "lookup",
                schema("OldRegion"),
                |_| true,
            )
            .unwrap();
            let reviews = AtomicUsize::new(0);
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .blocking_threads(0, 2)
                .build()
                .unwrap();
            let outcome = runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let mut client = connect_client(&peer, &cx, ReverseRequestHandlers::new()).await;
                client.set_final_result_cache_enabled(false);
                let mut budget = PaginationBudget::with_limits(PaginationLimits {
                    pages: 2,
                    items: if bound == "items" { 1 } else { 2 },
                    serialized_bytes: if bound == "bytes" { 512 } else { 1_024 },
                    cursor_bytes: 4,
                });
                if bound == "deadline" {
                    budget.deadline = Instant::now();
                }
                client
                    .refreshed_parameter_headers_with_budget(
                        &cx,
                        None,
                        &reviewed,
                        &|binding| {
                            assert_eq!(binding.header_name(), "Mcp-Param-Region");
                            assert_eq!(peer.captured.lock().unwrap().len(), 3);
                            reviews.fetch_add(1, Ordering::SeqCst);
                            true
                        },
                        budget,
                    )
                    .await
            });
            if bound == "admitted" {
                let replacement = outcome.expect("a bounded complete catalog can be reviewed");
                assert_eq!(replacement.bindings()[0].header_name(), "Mcp-Param-Region");
                assert_eq!(reviews.load(Ordering::SeqCst), 1);
            } else {
                let Err(HttpClientError::CoreResult(error)) = outcome else {
                    panic!("{bound} must stop the shared refresh before review");
                };
                assert_eq!(
                    error.message,
                    match bound {
                        "items" => PAGINATION_ITEM_LIMIT_ERROR,
                        "bytes" => PAGINATION_BYTE_LIMIT_ERROR,
                        "deadline" => PAGINATION_DEADLINE_ERROR,
                        _ => unreachable!(),
                    }
                );
                assert_eq!(reviews.load(Ordering::SeqCst), 0);
            }
            assert_eq!(reviewed.bindings()[0].header_name(), "Mcp-Param-OldRegion");
            let captured = peer.finish();
            assert_eq!(captured.len(), expected_pages + 1);
            for request in &captured[1..] {
                assert_eq!(request.body["method"], "tools/list");
            }
        }
    }

    #[test]
    fn live_loopback_reviewed_exchange_keeps_caller_clock_through_repair_and_mrtr() {
        let peer = Peer::start(vec![mismatch(), catalog(), input_required(), complete()]);
        let reviewed = ReviewedToolHeaders::new_for_loopback_http(
            peer.endpoint.clone(),
            "lookup",
            schema("OldRegion"),
            |_| true,
        )
        .unwrap();
        let caller_clock = Arc::new(VirtualClock::new());
        let caller_timer = TimerDriverHandle::with_virtual_clock(caller_clock);
        let runtime = RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .with_timer_driver(caller_timer)
            .blocking_threads(0, 2)
            .build()
            .unwrap();
        let ambient_clock = Arc::new(VirtualClock::new());
        let ambient_timer = TimerDriverHandle::with_virtual_clock(ambient_clock.clone());
        let ambient_runtime = RuntimeBuilder::current_thread()
            .with_timer_driver(ambient_timer.clone())
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        let ambient = ambient_runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let callbacks = Arc::new(AtomicUsize::new(0));
        let reviews = AtomicUsize::new(0);

        let outcome = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let expected_task = cx.task_id();
            assert_ne!(expected_task, ambient.task_id());
            let observed_callbacks = callbacks.clone();
            let handlers =
                ReverseRequestHandlers::new().with_modern_roots_list(move |callback_cx, _, _| {
                    assert_eq!(callback_cx.task_id(), expected_task);
                    assert_eq!(Cx::current().unwrap().task_id(), expected_task);
                    observed_callbacks.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async move {
                        asupersync::runtime::yield_now().await;
                        assert_eq!(Cx::current().unwrap().task_id(), expected_task);
                        Ok(serde_json::from_value(json!({"roots":[]})).unwrap())
                    })
                });
            let mut client = connect_client(&peer, &cx, handlers).await;
            let foreign_now = cx.now()
                + client.request_timeout_policy.absolute_timeout()
                + Duration::from_secs(1);
            ambient_clock.advance_to(foreign_now);
            let reviewer = |_: &ParameterHeaderBinding| {
                assert_eq!(Cx::current().unwrap().task_id(), expected_task);
                reviews.fetch_add(1, Ordering::SeqCst);
                true
            };
            let cancellation = McpRequestCancellation::new();
            let mut operation =
                std::pin::pin!(client.call_tool_with_reviewed_headers_and_cancellation(
                    &cx,
                    &cancellation,
                    json!({"region":"east","bodyOnly":"private"}),
                    &reviewed,
                    &reviewer,
                ));
            poll_fn(|task| {
                let _ambient = Cx::set_current(Some(ambient.clone()));
                let result = operation.as_mut().poll(task);
                assert_eq!(Cx::current().unwrap().task_id(), ambient.task_id());
                assert_eq!(ambient_timer.pending_count(), 0);
                result
            })
            .await
        });

        assert!(matches!(
            outcome,
            Ok(CoreResult::Final(FinalCoreResult::ToolsCall { .. }))
        ));
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        assert_eq!(reviews.load(Ordering::SeqCst), 1);
        let captured = peer.finish();
        assert_eq!(captured.len(), 5);
        assert_eq!(
            mirrored(&captured[1], "Mcp-Param-OldRegion").as_deref(),
            Some("east")
        );
        for index in [3, 4] {
            assert_eq!(
                mirrored(&captured[index], "Mcp-Param-Region").as_deref(),
                Some("east")
            );
            assert_eq!(mirrored(&captured[index], "Mcp-Param-OldRegion"), None);
            assert_eq!(
                captured[index].body["params"]["arguments"],
                json!({"region":"east","bodyOnly":"private"})
            );
        }
        assert_eq!(
            captured[4].body["params"]["inputResponses"]["roots"]["roots"],
            json!([])
        );
        drop(ambient);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        assert!(ambient_runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    #[test]
    fn live_loopback_reviewed_exchange_wakes_silent_callback_and_retires_without_retry() {
        #[derive(Default)]
        struct CountWake(AtomicUsize);

        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct CallbackDrop(Arc<AtomicUsize>);

        impl Drop for CallbackDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        for stop in ["request", "caller", "deadline"] {
            let peer = Peer::start(vec![input_required()]);
            let reviewed = ReviewedToolHeaders::new_for_loopback_http(
                peer.endpoint.clone(),
                "lookup",
                schema("Region"),
                |_| true,
            )
            .unwrap();
            let clock = Arc::new(VirtualClock::new());
            let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .with_timer_driver(timer.clone())
                .blocking_threads(0, 2)
                .build()
                .unwrap();
            let entered = Arc::new(AtomicBool::new(false));
            let dropped = Arc::new(AtomicUsize::new(0));
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let callback_entered = entered.clone();
                let callback_dropped = dropped.clone();
                let handlers =
                    ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
                        let entered = callback_entered.clone();
                        let dropped = callback_dropped.clone();
                        Box::pin(async move {
                            let _drop = CallbackDrop(dropped);
                            entered.store(true, Ordering::SeqCst);
                            std::future::pending::<()>().await;
                            Ok(serde_json::from_value(json!({"roots":[]})).unwrap())
                        })
                    });
                let mut client = connect_client(&peer, &cx, handlers).await;
                let timeout = client.request_timeout_policy.absolute_timeout();
                let cancellation = McpRequestCancellation::new();
                let reviewer = |_: &ParameterHeaderBinding| true;
                let mut operation =
                    Box::pin(client.call_tool_with_reviewed_headers_and_cancellation(
                        &cx,
                        &cancellation,
                        json!({"region":"east"}),
                        &reviewed,
                        &reviewer,
                    ));
                // Wait for real HTTP input_required and a polled Host callback.
                // No time advances after it parks until the selected signal.
                poll_fn(|task| {
                    assert!(operation.as_mut().poll(task).is_pending());
                    if entered.load(Ordering::SeqCst) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                let wakes = Arc::new(CountWake::default());
                let waker = Waker::from(wakes.clone());
                let mut task = Context::from_waker(&waker);
                assert!(operation.as_mut().poll(&mut task).is_pending());
                assert_eq!(wakes.0.load(Ordering::SeqCst), 0);

                match stop {
                    "request" => {
                        cancellation.cancel();
                    }
                    "caller" => cx.cancel_fast(asupersync::types::CancelKind::User),
                    "deadline" => {
                        clock.advance(u64::try_from(timeout.as_nanos()).unwrap() + 1);
                        let _ = timer.process_timers();
                    }
                    _ => unreachable!(),
                }
                assert!(
                    wakes.0.load(Ordering::SeqCst) > 0,
                    "{stop} must wake the call without a Host callback wake"
                );
                let Poll::Ready(Err(HttpClientError::CoreResult(error))) =
                    operation.as_mut().poll(&mut task)
                else {
                    panic!("{stop} must retire the pending reviewed call");
                };
                if stop == "deadline" {
                    assert_eq!(error.code, McpErrorCode::InternalError);
                    assert_eq!(
                        error.message,
                        "Reviewed tool call absolute timeout exceeded"
                    );
                    assert_eq!(error.data.unwrap()["timeoutSource"], "absolute");
                } else {
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                }
                drop(operation);
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
                assert_eq!(timer.pending_count(), 0);
            });
            assert_eq!(peer.finish().len(), 2, "{stop} sends no continuation");
            assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        }
    }

    #[test]
    fn live_loopback_repair_then_mrtr_reprojects_every_request_with_fresh_ids() {
        let (outcome, captured, callbacks) = exercise(
            vec![mismatch(), catalog(), input_required(), complete()],
            true,
            false,
            false,
        );
        assert!(matches!(
            outcome,
            Ok(CoreResult::Final(FinalCoreResult::ToolsCall { .. }))
        ));
        assert_eq!(callbacks, 1);
        assert_eq!(captured.len(), 5);
        let calls: Vec<_> = captured
            .iter()
            .filter(|call| call.body["method"] == "tools/call")
            .collect();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            mirrored(calls[0], "Mcp-Param-OldRegion").as_deref(),
            Some("east")
        );
        assert_eq!(mirrored(calls[0], "Mcp-Param-Region"), None);
        for call in &calls[1..] {
            assert_eq!(mirrored(call, "Mcp-Param-Region").as_deref(), Some("east"));
            assert_eq!(mirrored(call, "Mcp-Param-OldRegion"), None);
        }
        for call in &calls {
            assert_eq!(
                call.body["params"]["arguments"],
                json!({"region":"east","bodyOnly":"private"})
            );
            assert!(!call.headers.contains("private"));
        }
        assert_ne!(calls[1].body["params"], calls[2].body["params"]);
        let ids: HashSet<_> = captured
            .iter()
            .map(|call| call.body["id"].to_string())
            .collect();
        assert_eq!(ids.len(), captured.len());
    }

    #[test]
    fn live_loopback_mrtr_rejects_unadvertised_later_input_before_callbacks_and_retry() {
        let input_required = result(
            "tools/call",
            json!({
                "resultType":"input_required", "requestState":"private-state",
                "inputRequests":{
                    "a-valid":{"method":"roots/list"},
                    "z-private-input-key":{
                        "method":"sampling/createMessage",
                        "params":{"messages":[],"maxTokens":1}
                    }
                }
            }),
        );
        let (outcome, captured, callbacks) = exercise(vec![input_required], true, false, false);
        let Err(HttpClientError::CoreResult(error)) = outcome else {
            panic!("an unadvertised sampling input must reject the complete round");
        };
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(
            error.message,
            "MRTR input-required result requests an unadvertised client capability"
        );
        assert!(error.data.is_none());
        assert_eq!(callbacks, 0, "the earlier valid roots handler must not run");
        assert_eq!(captured.len(), 2, "a denied round sends no continuation");
        let call = &captured[1];
        assert_eq!(call.body["method"], "tools/call");
        assert_eq!(call.body["id"], 2);
        assert_eq!(
            call.body["params"]["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY],
            json!({"roots":{}})
        );
        assert_eq!(
            call.body["params"]["arguments"],
            json!({"region":"east","bodyOnly":"private"})
        );
        assert!(call.body["params"].get("inputResponses").is_none());
        assert!(call.body["params"].get("requestState").is_none());
        assert_eq!(
            mirrored(call, "Mcp-Param-OldRegion").as_deref(),
            Some("east")
        );
        assert_eq!(mirrored(call, "Mcp-Param-Region"), None);
        assert!(!call.headers.contains("private"));
    }

    #[test]
    fn live_loopback_denied_refresh_cannot_send_a_repaired_call() {
        let (outcome, captured, callbacks) =
            exercise(vec![mismatch(), catalog()], true, true, false);
        assert!(matches!(
            outcome,
            Err(HttpClientError::Connection(
                ClientHttpConnectionError::Modern(ModernHttpClientError::ParameterHeaders(
                    ToolHeaderDispatchError::DisclosureDenied
                ))
            ))
        ));
        assert_eq!(captured.len(), 3);
        assert_eq!(callbacks, 0);
    }

    #[test]
    fn live_loopback_second_refusal_does_not_reset_the_repair_budget() {
        let (outcome, captured, callbacks) = exercise(
            vec![mismatch(), catalog(), input_required(), mismatch()],
            true,
            false,
            false,
        );
        assert!(matches!(
            outcome,
            Err(HttpClientError::Connection(
                ClientHttpConnectionError::ParameterHeaderMismatch { .. }
            ))
        ));
        assert_eq!(captured.len(), 5);
        assert_eq!(callbacks, 1);
        assert_eq!(
            captured
                .iter()
                .filter(|call| call.body["method"] == "tools/list")
                .count(),
            1
        );
    }

    fn cumulative_input_budget_exchange(repair: bool, over_limit: bool) {
        let first_count = MAX_MRTR_TOTAL_INPUT_RESPONSES / 2;
        let second_count = MAX_MRTR_TOTAL_INPUT_RESPONSES - first_count + usize::from(over_limit);
        let mut replies = vec![input_required_with_roots("first", first_count)];
        if repair {
            replies.push(mismatch());
            replies.push(catalog());
        }
        replies.push(input_required_with_roots("second", second_count));
        if !over_limit {
            replies.push(complete());
        }
        let (outcome, captured, callbacks) = exercise(replies, true, false, false);
        if over_limit {
            assert!(matches!(
                outcome,
                Err(HttpClientError::CoreResult(error))
                    if error.code == McpErrorCode::InvalidParams
                        && error.message == "MRTR total input-response limit exceeded"
            ));
            assert_eq!(
                callbacks, first_count,
                "an over-budget round cannot invoke any reverse handler"
            );
        } else {
            assert!(matches!(
                outcome,
                Ok(CoreResult::Final(FinalCoreResult::ToolsCall { .. }))
            ));
            assert_eq!(callbacks, MAX_MRTR_TOTAL_INPUT_RESPONSES);
        }
        let calls: Vec<_> = captured
            .iter()
            .filter(|request| request.body["method"] == "tools/call")
            .collect();
        assert_eq!(
            calls.len(),
            2 + usize::from(repair) + usize::from(!over_limit),
            "an over-budget round cannot commit a continuation request"
        );
        assert_eq!(captured.len(), calls.len() + 1 + usize::from(repair));
        assert!(calls[0].body["params"].get("inputResponses").is_none());
        for call in calls.iter().skip(1) {
            assert_eq!(
                call.body["params"]["arguments"],
                json!({"region":"east","bodyOnly":"private"})
            );
            assert_eq!(call.body["params"]["requestState"], "opaque-state");
        }
        let first_responses = calls[1].body["params"]["inputResponses"]
            .as_object()
            .unwrap();
        assert_eq!(first_responses.len(), first_count);
        assert!(first_responses.keys().all(|key| key.starts_with("first-")));
        if repair {
            assert_eq!(
                calls[2].body["params"]["inputResponses"],
                calls[1].body["params"]["inputResponses"],
                "schema repair preserves the existing round's responses"
            );
            assert_eq!(
                mirrored(calls[2], "Mcp-Param-Region").as_deref(),
                Some("east")
            );
        }
        if !over_limit {
            let last_responses = calls.last().unwrap().body["params"]["inputResponses"]
                .as_object()
                .unwrap();
            assert_eq!(last_responses.len(), second_count);
            assert!(last_responses.keys().all(|key| key.starts_with("second-")));
        }
        let ids: HashSet<_> = captured
            .iter()
            .map(|request| request.body["id"].to_string())
            .collect();
        assert_eq!(ids.len(), captured.len());
    }

    #[test]
    fn live_loopback_cumulative_input_bound_accepts_exact_limit() {
        cumulative_input_budget_exchange(false, false);
    }

    #[test]
    fn live_loopback_cumulative_input_bound_rejects_before_callbacks_and_retry() {
        cumulative_input_budget_exchange(false, true);
    }

    #[test]
    fn live_loopback_schema_repair_preserves_exact_cumulative_input_limit() {
        cumulative_input_budget_exchange(true, false);
    }

    #[test]
    fn live_loopback_schema_repair_cannot_reset_cumulative_input_limit() {
        cumulative_input_budget_exchange(true, true);
    }

    #[test]
    fn live_loopback_schema_repair_retains_sampling_token_reservations() {
        let sample = |state: &str| {
            result(
                "tools/call",
                json!({
                    "resultType":"input_required", "requestState":state,
                    "inputRequests":{"sample":{"method":"sampling/createMessage","params":{
                        "messages":[{"role":"user","content":{"type":"text","text":"hello"}}],
                        "maxTokens":8
                    }}}
                }),
            )
        };
        for limit in [15, 16] {
            let mut replies = vec![sample("first"), mismatch(), catalog(), sample("second")];
            if limit == 16 {
                replies.push(complete());
            }
            let count = Arc::new(AtomicUsize::new(0));
            let called = Arc::clone(&count);
            let handlers = ReverseRequestHandlers::new()
                .with_modern_sampling_create_message(move |_, _, params| {
                    assert_eq!(params.max_tokens.as_u32(), Some(8));
                    called.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async {
                        Ok(serde_json::from_value(json!({
                            "role":"assistant", "model":"fixture",
                            "content":{"type":"text","text":"answer"}
                        }))
                        .unwrap())
                    })
                })
                .with_modern_sampling_token_limits(8, limit);
            let (outcome, captured) = exercise_with_handlers(replies, handlers, false, false);
            assert_eq!(captured.len(), 5 + usize::from(limit == 16));
            assert_eq!(captured[3].body["method"], "tools/list");
            let retry = &captured[2].body["params"];
            assert_eq!(retry["requestState"], "first");
            assert_eq!(retry["inputResponses"]["sample"]["model"], "fixture");
            assert_eq!(&captured[4].body["params"], retry);
            assert_eq!(
                mirrored(&captured[4], "Mcp-Param-Region").as_deref(),
                Some("east")
            );
            if limit == 16 {
                assert!(matches!(
                    outcome,
                    Ok(CoreResult::Final(FinalCoreResult::ToolsCall { .. }))
                ));
                assert_eq!(captured[5].body["params"]["requestState"], "second");
                assert_eq!(count.load(Ordering::SeqCst), 2);
            } else {
                assert!(matches!(
                    outcome,
                    Err(HttpClientError::CoreResult(error))
                        if error.code == McpErrorCode::InvalidParams
                            && error.message == "MRTR sampling token limit exceeded"
                ));
                assert_eq!(count.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[test]
    fn live_loopback_noncanonical_refusals_never_trigger_catalog_or_replay() {
        for changed in 0..5 {
            let mut reply = mismatch();
            match changed {
                0 => reply.status = 200,
                1 => reply.payload.as_mut().unwrap_err()["code"] = json!(-32602),
                2 => reply.payload.as_mut().unwrap_err()["message"] = json!("not canonical"),
                3 => reply.wrong_id = true,
                _ => reply.payload.as_mut().unwrap_err()["data"] = json!({}),
            }
            let (outcome, captured, callbacks) = exercise(vec![reply], true, false, false);
            assert!(outcome.is_err(), "refusal variant {changed}");
            assert_eq!(captured.len(), 2, "refusal variant {changed}");
            assert_eq!(callbacks, 0);
        }
    }

    #[test]
    fn live_loopback_without_handlers_returns_input_required_without_following() {
        let (outcome, captured, callbacks) = exercise(vec![input_required()], false, false, false);
        assert!(matches!(
            outcome,
            Ok(CoreResult::Final(
                FinalCoreResult::ToolsCallInputRequired { .. }
            ))
        ));
        assert_eq!(captured.len(), 2);
        assert_eq!(callbacks, 0);
    }

    #[test]
    fn live_loopback_precancelled_call_does_not_allocate_a_network_exchange() {
        let (outcome, captured, callbacks) = exercise(vec![], true, false, true);
        assert!(matches!(outcome, Err(HttpClientError::CoreResult(error))
            if error.code == McpErrorCode::RequestCancelled));
        assert_eq!(captured.len(), 1);
        assert_eq!(callbacks, 0);
    }
}
