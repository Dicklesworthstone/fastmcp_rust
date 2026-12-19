//! Public native-client calls against controllable asynchronous byte handles.
//! No process, reactor, blocking pool, helper thread, or private runtime is used.

use super::*;
use asupersync::io::ReadBuf;
use asupersync::runtime::RuntimeBuilder;
use std::io;
use std::sync::Mutex;
use std::task::{Context, Waker};

#[cfg(feature = "tasks")]
mod task_submission;

#[derive(Default)]
struct Wire {
    input: VecDeque<u8>,
    read_interruptions: usize,
    output: Vec<u8>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    expire_on_read: Option<Cx>,
    expire_on_write_failure: Option<Cx>,
    next_read_failure: Option<io::ErrorKind>,
    cancel_on_idle_read: Option<McpRequestCancellation>,
    cancel_on_blocked_write: Option<McpRequestCancellation>,
    reply_on_delimiter: Option<String>,
    write_budget: Option<usize>,
    // Accept only a prefix on one poll, then immediately allow the rest.
    next_write_limit: Option<usize>,
    // Inject one writer failure without copying bytes into the captured output.
    next_write_failure: Option<io::Result<usize>>,
    hold_flush: bool,
    completed_flushes: usize,
    read_dropped: bool,
    write_dropped: bool,
}

#[derive(Clone, Default)]
struct Peer(Arc<Mutex<Wire>>);

struct Reader(Peer);
struct Writer(Peer);

impl Peer {
    fn assert_handles_dropped(&self, dropped: bool) {
        let wire = self.0.lock().unwrap();
        assert_eq!(wire.read_dropped, dropped, "native reader");
        assert_eq!(wire.write_dropped, dropped, "native writer");
    }

    fn input(&self, source: &str) {
        let wake = {
            let mut wire = self.0.lock().unwrap();
            wire.input.extend(source.bytes());
            wire.read_waker.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn result(&self, id: i64, result: Value) {
        self.input(&format!(
            "{}\n",
            serde_json::json!({"jsonrpc":"2.0", "id":id, "result":result}),
        ));
    }

    fn resume(&self) {
        let wake = {
            let mut wire = self.0.lock().unwrap();
            wire.write_budget = None;
            wire.hold_flush = false;
            wire.write_waker.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn messages(&self) -> Vec<JsonRpcMessage> {
        let bytes = self.0.lock().unwrap().output.clone();
        std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut wire = self.0.0.lock().unwrap();
        let result = if let Some(failure) = wire.next_read_failure.take() {
            Err(failure.into())
        } else if wire.read_interruptions > 0 {
            wire.read_interruptions -= 1;
            Err(io::ErrorKind::Interrupted.into())
        } else if wire.input.is_empty() {
            wire.read_waker = Some(task.waker().clone());
            if let Some(cancellation) = wire.cancel_on_idle_read.take() {
                drop(wire);
                cancellation.cancel();
            }
            return Poll::Pending;
        } else {
            let count = buffer.remaining().min(wire.input.len());
            let bytes: Vec<_> = wire.input.drain(..count).collect();
            buffer.put_slice(&bytes);
            Ok(())
        };
        if let Some(caller) = wire.expire_on_read.take() {
            drop(wire);
            caller.cancel_with(asupersync::CancelKind::Deadline, None);
        }
        Poll::Ready(result)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.0.lock().unwrap().read_dropped = true;
    }
}

impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = self.0.0.lock().unwrap();
        if wire.write_budget == Some(0) {
            wire.write_waker = Some(task.waker().clone());
            if let Some(cancellation) = wire.cancel_on_blocked_write.take() {
                drop(wire);
                cancellation.cancel();
            }
            return Poll::Pending;
        }
        if let Some(failure) = wire.next_write_failure.take() {
            if let Some(caller) = wire.expire_on_write_failure.take() {
                drop(wire);
                caller.cancel_with(asupersync::CancelKind::Timeout, None);
            }
            return Poll::Ready(failure);
        }
        let count = wire
            .write_budget
            .map_or(buffer.len(), |budget| budget.min(buffer.len()));
        let count = wire.next_write_limit.take().map_or(count, |n| n.min(count));
        wire.output.extend_from_slice(&buffer[..count]);
        if let Some(budget) = &mut wire.write_budget {
            *budget -= count;
        }
        if buffer[..count].ends_with(b"\n")
            && let Some(reply) = wire.reply_on_delimiter.take()
        {
            drop(wire);
            self.0.input(&reply);
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wire = self.0.0.lock().unwrap();
        if wire.hold_flush {
            wire.write_waker = Some(task.waker().clone());
            Poll::Pending
        } else {
            wire.completed_flushes += 1;
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.0.0.lock().unwrap().write_dropped = true;
    }
}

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
            .expect("native client must remain on the caller's bounded runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

fn builder() -> AsyncStdioClientBuilder {
    AsyncStdioClient::builder(ClientInfo {
        name: "native-client".to_owned(),
        version: "1".to_owned(),
    })
}

fn assert_send<F: Future + Send>(future: F) -> F {
    future
}

async fn connect(cx: &Cx) -> (AsyncStdioClient, Peer) {
    connect_with(cx, builder(), serde_json::json!({})).await
}

async fn connect_with(
    cx: &Cx,
    builder: AsyncStdioClientBuilder,
    capabilities: Value,
) -> (AsyncStdioClient, Peer) {
    let peer = Peer::default();
    peer.result(
        1,
        serde_json::json!({
            "resultType":"complete", "supportedVersions":["2026-07-28"],
            "capabilities":capabilities, "ttlMs":0, "cacheScope":"private"
        }),
    );
    let client =
        assert_send(builder.connect_stdio_io(cx, Reader(peer.clone()), Writer(peer.clone())))
            .await
            .unwrap();
    let JsonRpcMessage::Request(discover) = &peer.messages()[0] else {
        // ubs:ignore[rust.ownership.panic-macro] Test assertion on the discovery frame direction.
        panic!("connect must publish discovery");
    };
    assert_eq!(discover.method, "server/discover");
    assert_eq!(discover.id, Some(RequestId::Number(1)));
    assert_eq!(
        discover.params.as_ref().unwrap()["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
        "native-client",
    );
    (client, peer)
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    poll_fn(|task| Poll::Ready(future.as_mut().poll(task))).await
}

async fn final_result(
    cx: &Cx,
    client: &mut AsyncStdioClient,
    execution: &mut AsyncStdioRequestExecution,
) -> CoreResult {
    loop {
        match client
            .next_event(cx, &McpRequestCancellation::new(), execution)
            .await
            .unwrap()
        {
            Some(AsyncStdioRequestEvent::Result(result)) => return *result,
            Some(AsyncStdioRequestEvent::Notification(_)) => {}
            // ubs:ignore[rust.ownership.panic-macro] Test requires a terminal result.
            None => panic!("execution ended without a result"),
        }
    }
}

fn tools() -> Value {
    serde_json::json!({"resultType":"complete", "tools":[], "ttlMs":0, "cacheScope":"private"})
}

// Make one physical read contain the selected result and the supplied tail.
// Only the first frame is delivered before the next application call.
async fn client_with_read_ahead(cx: &Cx, tail: &str) -> (AsyncStdioClient, Peer) {
    let (mut client, peer) = connect(cx).await;
    let live = McpRequestCancellation::new();
    let mut first = client
        .execute_core(cx, &live, "tools/list", serde_json::json!({}))
        .await
        .unwrap();
    peer.result(2, tools());
    peer.input(tail);
    assert!(matches!(
        final_result(cx, &mut client, &mut first).await,
        CoreResult::Final(FinalCoreResult::ToolsList { .. })
    ));
    assert!(peer.0.lock().unwrap().input.is_empty());
    assert_eq!(peer.messages().len(), 2);
    (client, peer)
}

#[test]
fn async_stdio_client_routes_buffered_frames_before_the_next_request() {
    const PROGRESS: &str = concat!(
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"next","progress":1}}"#,
        "\r\n",
    );
    const REPLY: &str = concat!(
        r#"{"jsonrpc":"2.0","id":3.00,"result":{"resultType":"complete","content":[]}}"#,
        "\n",
    );
    run(|cx| async move {
        let tail = format!(" \r\n{PROGRESS}\n{REPLY}");
        let (mut client, peer) = client_with_read_ahead(&cx, &tail).await;
        let live = McpRequestCancellation::new();
        let mut owner = client
            .execute_core(
                &cx,
                &live,
                "tools/call",
                serde_json::json!({
                    "name":"next", "arguments":{}, "_meta":{"progressToken":"next"}
                }),
            )
            .await
            .unwrap();
        assert_eq!(owner.request_id(), &RequestId::Number(3));
        let replies = client.take_uncorrelated_responses();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].id, Some(RequestId::Integer("3.00".to_owned())));
        let notices = client.take_server_notifications();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].params.as_ref().unwrap()["progressToken"], "next");
        let mut waiting = Box::pin(client.next_event(&cx, &live, &mut owner));
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        // The exact same two frames received after publication now belong
        // to this request. Neither earlier frame may have advanced its state.
        peer.input(&tail);
        assert!(matches!(
            waiting.await.unwrap(),
            Some(AsyncStdioRequestEvent::Notification(_))
        ));
        assert!(matches!(
            client.next_event(&cx, &live, &mut owner).await.unwrap(),
            Some(AsyncStdioRequestEvent::Result(_))
        ));
        assert!(client.take_uncorrelated_responses().is_empty());
        assert!(client.take_server_notifications().is_empty());
        assert_eq!(peer.messages().len(), 3);
    });
}

#[test]
fn async_stdio_client_buffered_blank_and_partial_lines_do_not_block_publication() {
    run(|cx| async move {
        for partial in [false, true] {
            let prefix = if partial { "{\"jsonrpc\":\"2.0\"," } else { "" };
            let tail = format!("\r\n \t\n{prefix}");
            let (mut client, peer) = client_with_read_ahead(&cx, &tail).await;
            let live = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            assert_eq!(peer.messages().len(), 3);
            assert_eq!(owner.request_id(), &RequestId::Number(3));
            if partial {
                peer.input("\"id\":91,\"result\":null}\n");
            }
            peer.result(3, tools());
            assert!(matches!(
                final_result(&cx, &mut client, &mut owner).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            let replies = client.take_uncorrelated_responses();
            assert_eq!(replies.len(), usize::from(partial));
            if partial {
                assert_eq!(replies[0].id, Some(RequestId::Number(91)));
                assert_eq!(replies[0].result, Some(Value::Null));
            }
        }
    });
}

#[test]
fn async_stdio_client_prefix_cannot_claim_later_request_generations() {
    run(|cx| async move {
        let live = McpRequestCancellation::new();
        for claimed in [3, 4] {
            let (mut client, peer) =
                client_with_read_ahead(&cx, "\r\n \t\n{\"jsonrpc\":\"2.0\",").await;
            let mut first = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let mut second = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            assert_eq!(peer.messages().len(), 4);
            peer.input(&format!("\"id\":{claimed}.00,\"result\":null}}\r\n"));
            let mut waiting = Box::pin(client.next_event(&cx, &live, &mut first));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            drop(waiting);
            assert_eq!(client.executor.pending_records().len(), 2);
            let replies = client.take_uncorrelated_responses();
            assert_eq!(replies.len(), 1);
            assert_eq!(
                replies[0].id,
                Some(RequestId::Integer(format!("{claimed}.00")))
            );
            assert_eq!(replies[0].result, Some(Value::Null));

            peer.result(4, tools());
            peer.result(3, tools());
            for owner in [&mut first, &mut second] {
                assert!(matches!(
                    final_result(&cx, &mut client, owner).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
            }
            assert!(client.take_uncorrelated_responses().is_empty());
        }

        // Leading whitespace alone can be part of a genuine later reply.
        let (mut client, peer) = client_with_read_ahead(&cx, "\n \t").await;
        let mut owner = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.result(3, tools());
        assert!(matches!(
            final_result(&cx, &mut client, &mut owner).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        assert!(client.take_uncorrelated_responses().is_empty());
    });
}

#[test]
fn async_stdio_client_prefix_keeps_an_older_sibling_routable() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut sibling = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        let mut selected = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.result(3, tools());
        peer.input(r#"{"jsonrpc":"2.0","id":2,"result":"#);
        final_result(&cx, &mut client, &mut selected).await;
        assert!(peer.0.lock().unwrap().input.is_empty());

        let mut newer = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.input(&format!("{}}}\n", tools()));
        peer.result(4, tools());
        for owner in [&mut newer, &mut sibling] {
            assert!(matches!(
                final_result(&cx, &mut client, owner).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
        }
        assert!(client.take_uncorrelated_responses().is_empty());
    });
}

#[test]
fn async_stdio_client_buffered_error_prevents_the_next_write() {
    run(|cx| async move {
        for (tail, code) in [
            ("{malformed}\n", McpErrorCode::InternalError),
            (
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"invalid\"}}\n",
                McpErrorCode::InternalError,
            ),
            (
                "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"invalid\"}}\n",
                McpErrorCode::InvalidRequest,
            ),
        ] {
            let (mut client, peer) = client_with_read_ahead(&cx, tail).await;
            let before = peer.0.lock().unwrap().output.len();
            let live = McpRequestCancellation::new();
            let error = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap_err();
            assert_eq!(error.code, code);
            if code == McpErrorCode::InvalidRequest {
                assert_eq!(error.message, "Peer response omitted a request ID");
            } else {
                assert_eq!(error.message, crate::TRANSPORT_CODEC_ERROR);
            }
            assert!(client.is_closed());
            peer.assert_handles_dropped(true);
            assert_eq!(peer.0.lock().unwrap().output.len(), before);
            assert!(client.executor.pending_records().is_empty());
            assert!(client.take_cancellation_events().is_empty());
        }
    });
}

#[test]
fn async_stdio_client_terminal_ingress_releases_both_handles() {
    run(|cx| async move {
        for include_id in [true, false] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut request = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let before = peer.0.lock().unwrap().output.clone();
            let mut reply = serde_json::json!({
                "jsonrpc":"2.0", "error":{"code":-32600,"message":"invalid"}
            });
            if include_id {
                reply["id"] = serde_json::json!(2);
            }
            peer.input(&format!("{reply}\n"));
            let error = client
                .next_event(&cx, &live, &mut request)
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            peer.assert_handles_dropped(!include_id);
            assert_eq!(client.is_closed(), !include_id);
            assert_eq!(peer.0.lock().unwrap().output, before);
            assert!(
                client
                    .next_event(&cx, &live, &mut request)
                    .await
                    .unwrap()
                    .is_none()
            );
            if include_id {
                assert_eq!(error.message, "invalid");
                peer.result(3, tools());
                client.list_tools(&cx, &live, None).await.unwrap();
                assert_eq!(peer.messages().len(), 3);
            } else {
                assert_eq!(error.message, "Peer response omitted a request ID");
                assert!(client.list_tools(&cx, &live, None).await.is_err());
                assert_eq!(peer.0.lock().unwrap().output, before);
            }
        }
    });
}

#[test]
fn async_stdio_client_buffered_reverse_request_precedes_application_publication() {
    run(|cx| async move {
        let tail = "{\"jsonrpc\":\"2.0\",\"id\":3.00,\"method\":\"roots/list\",\"params\":{}}\n";
        let (mut client, peer) = client_with_read_ahead(&cx, tail).await;
        let live = McpRequestCancellation::new();
        let mut owner = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), 4);
        assert!(matches!(
            &messages[2],
            JsonRpcMessage::Response(reply)
                if reply.id == Some(RequestId::Integer("3.00".to_owned()))
                    && reply.error.as_ref().and_then(|error| error.code.as_i32()) == Some(-32601)
        ));
        assert!(matches!(
            &messages[3],
            JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(3))
        ));
        peer.result(3, tools());
        assert!(matches!(
            final_result(&cx, &mut client, &mut owner).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
    });
}

#[test]
fn async_stdio_proxy_reverse_reply_precedes_only_an_unstarted_line() {
    run(|cx| async move {
        for budget in [None, Some(0), Some(7)] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            peer.0.lock().unwrap().write_budget = budget;
            let mut sending = Box::pin(proxy_list(&cx, &mut client, &live));
            if budget.is_some() {
                assert!(poll_once(sending.as_mut()).await.is_pending());
            }
            // Same numeric ID in the opposite direction. The reply must
            // echo the peer's spelling without claiming our pending call.
            peer.input(concat!(
                r#"{"jsonrpc":"2.0","id":2.00,"method":"roots/list","params":{}}"#,
                "\n",
            ));
            peer.resume();
            let mut owner = sending.await.unwrap();
            let partial = budget == Some(7);
            assert_eq!(client.executor.has_external_controls(&cx).unwrap(), partial);
            client.flush_deferred_controls(&cx).await.unwrap();
            let messages = peer.messages();
            assert_eq!(messages.len(), 3);
            let (reply, request) = if partial { (2, 1) } else { (1, 2) };
            assert!(matches!(
                &messages[reply],
                JsonRpcMessage::Response(response)
                    if response.id == Some(RequestId::Integer("2.00".to_owned()))
                        && response.error.as_ref().and_then(|e| e.code.as_i32()) == Some(-32601)
            ));
            assert!(matches!(
                &messages[request],
                JsonRpcMessage::Request(request)
                    if request.id == Some(RequestId::Number(2)) && request.method == "tools/list"
            ));
            peer.result(2, tools());
            assert!(matches!(
                final_result(&cx, &mut client, &mut owner).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert!(client.take_uncorrelated_responses().is_empty());
        }
    });
}

#[test]
fn async_stdio_catalog_yield_after_staging_preserves_unwritten_id() {
    run(|cx| async move {
        let caller = Cx::for_testing();
        assert!(caller.timer_driver().is_none());
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            // Discovery and twenty round trips use 63 ready turns (reserve,
            // write, read). The next reserve stages ID 22 just before yield.
            for id in 2..=21 {
                peer.result(id, tools());
                client.list_tools(&caller, &live, None).await.unwrap();
            }
            let executor = client.executor.clone();
            let token = McpRequestCancellation::new();
            let params = fastmcp_protocol::ListToolsParams::default();
            let mut waiting = Box::pin(client.list_all_tools(&caller, &token, params));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            let records = executor.pending_records();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].request_id, RequestId::Number(22));
            assert_eq!(peer.messages().len(), 21);
            if cancel {
                token.cancel();
                assert_eq!(
                    waiting.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert!(executor.pending_records().is_empty());
                assert_eq!(client.next_id, 22);
                assert_eq!(peer.messages().len(), 21);
                peer.result(22, tools());
                client.list_tools(&caller, &live, None).await.unwrap();
            } else {
                peer.result(22, tools());
                assert_eq!(waiting.await.unwrap().pages().len(), 1);
            }
            let messages = peer.messages();
            assert_eq!(messages.len(), 22);
            for (id, message) in (2..=22).zip(messages.iter().skip(1)) {
                assert!(matches!(
                    message,
                    JsonRpcMessage::Request(sent)
                        if sent.method == "tools/list" && sent.id == Some(RequestId::Number(id))
                ));
            }
            assert_eq!(client.next_id, 23);
            assert!(!client.has_pending_protocol_work());
        }
    });
}

#[test]
fn async_stdio_catalog_yields_without_time_authority_only_for_ready_input() {
    use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

    run(|cx| async move {
        let restricted = {
            let _mask = Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK);
            Cx::current().unwrap()
        };
        assert!(!restricted.capabilities().time);
        for missing_result in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            for id in 100..180 {
                peer.result(id, serde_json::json!({}));
            }
            if !missing_result {
                peer.result(2, tools());
            }
            let params = fastmcp_protocol::ListToolsParams::default();
            let mut waiting = Box::pin(client.list_all_tools(&restricted, &token, params));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            let result = waiting.await;
            if missing_result {
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert!(error.message.contains("time capability"));
                client.flush_deferred_controls(&cx).await.unwrap();
                assert!(matches!(
                    peer.messages().last(),
                    Some(JsonRpcMessage::Request(control))
                        if control.method == "notifications/cancelled"
                            && control.params.as_ref().unwrap()["requestId"] == 2
                ));
            } else {
                let catalog = result.unwrap();
                assert_eq!(catalog.pages().len(), 1);
                assert_eq!(catalog.item_count(), 0);
                assert_eq!(peer.messages().len(), 2);
            }
            let replies = client.take_uncorrelated_responses();
            assert_eq!(replies.len(), 80);
            for (id, reply) in (100..180).zip(replies) {
                assert_eq!(reply.id, Some(RequestId::Number(id)));
            }
            assert_eq!(client.next_id, 3);
            assert!(!client.is_closed());
        }
    });
}

#[test]
fn async_stdio_timerless_short_write_distinguishes_a_ready_remainder_from_a_stall() {
    run(|cx| async move {
        let caller = timerless_caller();
        assert!(caller.timer_driver().is_none());
        for stalled in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.next_write_limit = Some(7);
                wire.write_budget = stalled.then_some(7);
                wire.reply_on_delimiter = Some(format!(
                    "{}\n",
                    serde_json::json!({"jsonrpc":"2.0","id":2,"result":tools()}),
                ));
                wire.output.len()
            };
            let params = fastmcp_protocol::ListToolsParams::default();
            let mut waiting = Box::pin(client.list_all_tools(&caller, &token, params));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
            peer.assert_handles_dropped(false);
            let result = waiting.await;
            if stalled {
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert!(error.message.contains("timer driver"));
                peer.assert_handles_dropped(true);
                assert!(client.is_closed());
                peer.resume();
                assert!(client.list_tools(&cx, &token, None).await.is_err());
                assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
            } else {
                assert_eq!(result.unwrap().pages().len(), 1);
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, JsonRpcMessage::Request(sent)]
                        if sent.method == "tools/list" && sent.id == Some(RequestId::Number(2))
                ));
                assert_eq!(peer.0.lock().unwrap().completed_flushes, 2);
                assert!(!client.is_closed());
            }
        }
    });
}

fn timerless_caller() -> Cx {
    let deadline = Cx::for_testing().now().saturating_add_nanos(60_000_000_000);
    Cx::for_testing_with_budget(asupersync::Budget::new().with_deadline(deadline))
}

#[test]
fn async_stdio_timerless_catalog_requires_time_only_after_ready_chunks() {
    run(|cx| async move {
        let caller = timerless_caller();
        for missing in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            let mut reply = " ".repeat(80 * 1024);
            reply.push('\n');
            if !missing {
                let result = serde_json::json!({"jsonrpc":"2.0","id":2,"result":tools()});
                reply.push_str(&result.to_string());
                reply.push('\n');
            }
            peer.0.lock().unwrap().reply_on_delimiter = Some(reply);
            let params = fastmcp_protocol::ListToolsParams::default();
            let mut waiting = Box::pin(client.list_all_tools(&caller, &token, params));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            assert!(!peer.0.lock().unwrap().input.is_empty());
            let result = waiting.await;
            assert!(peer.0.lock().unwrap().input.is_empty());
            if missing {
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert!(error.message.contains("timer driver"));
                client.flush_deferred_controls(&caller).await.unwrap();
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, JsonRpcMessage::Request(sent)]
                        if sent.method == "notifications/cancelled"
                            && sent.params.as_ref().unwrap()["requestId"] == 2
                ));
            } else {
                let catalog = result.unwrap();
                assert_eq!(catalog.pages().len(), 1);
                assert_eq!(catalog.item_count(), 0);
                assert_eq!(peer.messages().len(), 2);
            }
            assert!(!client.is_closed());
            assert_eq!(client.next_id, 3);
        }
    });
}

#[test]
fn async_stdio_timerless_control_keeps_its_yield_across_a_transient_interruption() {
    run(|cx| async move {
        let caller = timerless_caller();
        for failure in [io::ErrorKind::Interrupted, io::ErrorKind::BrokenPipe] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(&caller, &token, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            client.cancel(&caller, &mut owner).unwrap();
            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.next_write_failure = Some(Err(failure.into()));
                wire.next_write_limit = Some(7);
                wire.output.len()
            };
            let mut flushing = Box::pin(client.flush_deferred_controls(&caller));
            if failure == io::ErrorKind::BrokenPipe {
                assert_eq!(flushing.await.unwrap_err().code, McpErrorCode::InternalError);
                assert!(client.is_closed());
                peer.assert_handles_dropped(true);
                assert_eq!(peer.0.lock().unwrap().output.len(), before);
                continue;
            }
            assert!(poll_once(flushing.as_mut()).await.is_pending());
            assert_eq!(peer.0.lock().unwrap().output.len(), before);
            assert!(poll_once(flushing.as_mut()).await.is_pending());
            assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
            flushing.await.unwrap();
            assert!(matches!(
                peer.messages().as_slice(),
                [_, _, JsonRpcMessage::Request(sent)]
                    if sent.method == "notifications/cancelled"
                        && sent.params.as_ref().unwrap()["requestId"] == 2
            ));
            assert!(!client.executor.has_external_controls(&caller).unwrap());
            assert!(!client.is_closed());
        }
    });
}

#[test]
fn async_stdio_client_replacing_a_waiter_cannot_renew_the_read_retry_limit() {
    run(|cx| async move {
        let caller = timerless_caller();
        for interruptions in [64, 65] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(&caller, &token, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            assert_eq!(owner.request_id(), &RequestId::Number(2));
            peer.result(2, tools());
            let queued = {
                let mut wire = peer.0.lock().unwrap();
                wire.read_interruptions = interruptions;
                wire.input.clone()
            };
            // Keep the execution but drop its waiter on every suspension,
            // including any client batch yield before the next physical read.
            let mut settled = None;
            for _ in 0..128 {
                let mut waiting = Box::pin(client.next_event(&caller, &token, &mut owner));
                if let Poll::Ready(result) = poll_once(waiting.as_mut()).await {
                    settled = Some(result);
                    break;
                }
            }
            let result = settled.expect("a finite retry bound must settle the waiter");
            assert_eq!(peer.0.lock().unwrap().read_interruptions, 0);
            assert_eq!(peer.messages().len(), 2);
            if interruptions == 64 {
                assert!(matches!(
                    result.unwrap(),
                    Some(AsyncStdioRequestEvent::Result(page))
                        if matches!(*page, CoreResult::Final(FinalCoreResult::ToolsList { .. }))
                ));
                assert!(peer.0.lock().unwrap().input.is_empty());
                assert!(!client.is_closed());
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InternalError);
                assert!(error.message.contains("cooperative-stop retries"));
                assert_eq!(peer.0.lock().unwrap().input, queued);
                assert!(client.is_closed());
                peer.assert_handles_dropped(true);
            }
            assert!(
                client
                    .next_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    });
}

#[test]
fn async_stdio_client_reader_expiry_preserves_sibling_frame_and_real_io_timeout_is_terminal() {
    run(|cx| async move {
        for failure in [
            None,
            Some(io::ErrorKind::Interrupted),
            Some(io::ErrorKind::TimedOut),
        ] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut selected = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let waiter = timerless_caller();
            let reply = format!("{{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}}\n", tools());
            let (prefix, suffix) = reply.split_at(17);
            peer.input(prefix);
            {
                let mut wire = peer.0.lock().unwrap();
                wire.expire_on_read = Some(waiter.clone());
                wire.next_read_failure = failure;
            }
            let error = client
                .next_event(&waiter, &live, &mut selected)
                .await
                .unwrap_err();
            assert!(waiter.is_cancel_requested());
            let timed_out = failure == Some(io::ErrorKind::TimedOut);
            assert_eq!(client.is_closed(), timed_out);
            peer.assert_handles_dropped(timed_out);
            let remaining = if failure.is_some() { prefix } else { "" };
            {
                let wire = peer.0.lock().unwrap();
                assert!(wire.input.iter().copied().eq(remaining.bytes()));
            }
            if timed_out {
                // A simultaneous caller stop cannot mask an adapter failure.
                assert_eq!(error.code, McpErrorCode::InternalError);
                let lost = client
                    .next_event(&cx, &live, &mut sibling)
                    .await
                    .unwrap_err();
                assert_eq!(lost.code, error.code);
                assert_eq!(lost.message, error.message);
                assert_eq!(peer.messages().len(), 3);
            } else {
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                // A stop reported for the expired caller cannot spend a
                // live sibling's budget for retrying an interrupted read.
                peer.0.lock().unwrap().read_interruptions = 64;
                peer.input(suffix);
                assert!(matches!(
                    final_result(&cx, &mut client, &mut sibling).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, _, JsonRpcMessage::Request(cancel)]
                        if cancel.method == "notifications/cancelled"
                            && cancel.params.as_ref().unwrap()["requestId"] == 2
                ));
            }
            for owner in [&mut selected, &mut sibling] {
                let next = client.next_event(&cx, &live, owner).await.unwrap();
                assert!(next.is_none());
            }
        }
    });
}

#[test]
fn async_stdio_client_timerless_pending_poll_honors_same_turn_cancellation() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let observer = McpRequestCancellation::new();
            if cancel {
                peer.0.lock().unwrap().cancel_on_idle_read = Some(observer.clone());
            }
            let error = client
                .next_event(&timerless_caller(), &observer, &mut owner)
                .await
                .unwrap_err();
            assert_eq!(observer.is_cancel_requested(), cancel);
            if cancel {
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                client.flush_deferred_controls(&cx).await.unwrap();
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, JsonRpcMessage::Request(sent)]
                        if sent.method == "notifications/cancelled"
                            && sent.params.as_ref().unwrap()["requestId"] == 2
                ));
            } else {
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert!(error.message.contains("timer driver"));
                peer.result(2, tools());
                final_result(&cx, &mut client, &mut owner).await;
                assert_eq!(peer.messages().len(), 2);
            }
            assert!(!client.is_closed());
            peer.assert_handles_dropped(false);
        }
    });
}

#[test]
fn async_stdio_client_writer_expiry_respects_publication_boundary() {
    run(|cx| async move {
        for partial in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let waiter = timerless_caller();
            let before = peer.0.lock().unwrap().output.clone();
            let mut sending =
                Box::pin(client.execute_core(&waiter, &live, "tools/list", serde_json::json!({})));
            if partial {
                peer.0.lock().unwrap().next_write_limit = Some(7);
                assert!(poll_once(sending.as_mut()).await.is_pending());
            }
            {
                let mut wire = peer.0.lock().unwrap();
                wire.expire_on_write_failure = Some(waiter.clone());
                wire.next_write_failure = Some(Err(io::ErrorKind::Interrupted.into()));
            }
            assert_eq!(
                sending.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert!(waiter.is_cancel_requested());
            assert_eq!(client.is_closed(), partial);
            peer.assert_handles_dropped(partial);
            if partial {
                let written = peer.0.lock().unwrap().output.clone();
                assert!(written.starts_with(&before));
                assert_eq!(written.len(), before.len() + 7);
                let lost = client
                    .next_event(&cx, &live, &mut sibling)
                    .await
                    .unwrap_err();
                assert_eq!(lost.code, McpErrorCode::InternalError);
                assert!(client.list_tools(&cx, &live, None).await.is_err());
                assert_eq!(peer.0.lock().unwrap().output, written);
            } else {
                assert_eq!(peer.0.lock().unwrap().output, before);
                assert!(!client.executor.has_external_controls(&cx).unwrap());
                peer.result(2, tools());
                final_result(&cx, &mut client, &mut sibling).await;
                peer.result(3, tools());
                client.list_tools(&cx, &live, None).await.unwrap();
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, JsonRpcMessage::Request(retry)]
                        if retry.id == Some(RequestId::Number(3)) && retry.method == "tools/list"
                ));
            }
        }
    });
}

#[test]
fn async_stdio_client_unsent_control_expiry_resumes_under_live_driver() {
    run(|cx| async move {
        for failure in [io::ErrorKind::Interrupted, io::ErrorKind::TimedOut] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            client.cancel(&cx, &mut owner).unwrap();
            let waiter = timerless_caller();
            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.expire_on_write_failure = Some(waiter.clone());
                wire.next_write_failure = Some(Err(failure.into()));
                wire.output.clone()
            };
            // A new publication drives the control before taking an ID.
            let error = client
                .execute_core(&waiter, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap_err();
            assert!(waiter.is_cancel_requested());
            assert_eq!(peer.0.lock().unwrap().output, before);
            assert_eq!(client.next_id, 3);
            if failure == io::ErrorKind::TimedOut {
                assert_eq!(error.code, McpErrorCode::InternalError);
                assert!(client.is_closed());
                peer.assert_handles_dropped(true);
            } else {
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert!(client.executor.has_external_controls(&cx).unwrap());
                peer.result(3, tools());
                client.list_tools(&cx, &live, None).await.unwrap();
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, JsonRpcMessage::Request(cancel), JsonRpcMessage::Request(next)]
                        if cancel.method == "notifications/cancelled"
                            && cancel.params.as_ref().unwrap()["requestId"] == 2
                            && next.id == Some(RequestId::Number(3))
                ));
                assert!(!client.executor.has_external_controls(&cx).unwrap());
                peer.assert_handles_dropped(false);
            }
        }
    });
}

#[test]
fn async_stdio_timerless_proxy_finishes_an_ingress_probe_before_writing() {
    run(|cx| async move {
        let caller = timerless_caller();
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            peer.input(&" ".repeat(80 * 1024));
            peer.input("\n");
            peer.input(&log_frame("queued"));
            let mut sending = Box::pin(proxy_list(&caller, &mut client, &token));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert_eq!(peer.messages().len(), 1);
            if cancel {
                token.cancel();
                assert_eq!(
                    sending.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(peer.messages().len(), 1);
                assert_eq!(client.next_id, 2);
                assert!(client.executor.pending_records().is_empty());
            } else {
                let mut owner = sending.await.unwrap();
                assert_eq!(owner.request_id(), &RequestId::Number(2));
                assert_eq!(peer.messages().len(), 2);
                let retained = client.take_server_notifications();
                assert_eq!(retained.len(), 1);
                assert_eq!(retained[0].params.as_ref().unwrap()["data"], "queued");
                peer.result(2, tools());
                assert!(matches!(
                    final_result(&caller, &mut client, &mut owner).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
            }
            peer.assert_handles_dropped(false);
        }
    });
}

#[test]
fn async_stdio_client_yields_to_cancellation_before_a_busy_peer_finishes() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            for id in 100..180 {
                peer.result(id, serde_json::json!({}));
            }
            peer.result(2, tools());
            let observer = McpRequestCancellation::new();
            let mut waiting = Box::pin(client.next_event(&cx, &observer, &mut owner));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            if cancel {
                observer.cancel();
                assert_eq!(
                    waiting.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
            } else {
                assert!(matches!(
                    waiting.await.unwrap(),
                    Some(MemoryRequestEvent::Result(result))
                        if matches!(*result, CoreResult::Final(FinalCoreResult::ToolsList { .. }))
                ));
            }
            assert!(
                client
                    .next_event(&cx, &live, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
            let mut next = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            assert_eq!(next.request_id(), &RequestId::Number(3));
            peer.result(3, tools());
            final_result(&cx, &mut client, &mut next).await;
            let replies = client.take_uncorrelated_responses();
            assert_eq!(replies.len(), 80);
            for (id, reply) in (100..180).zip(replies) {
                assert_eq!(reply.id, Some(RequestId::Number(id)));
            }
            let messages = peer.messages();
            assert_eq!(messages.len(), if cancel { 4 } else { 3 });
            if cancel {
                assert!(matches!(
                    &messages[2],
                    JsonRpcMessage::Request(notice)
                        if notice.method == "notifications/cancelled"
                            && notice.params.as_ref().unwrap()["requestId"] == 2
                ));
            }
        }
    });
}

#[test]
fn async_stdio_client_yields_during_ready_input_while_writes_are_blocked() {
    run(|cx| async move {
        for control in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let executor = client.executor.clone();
            if control {
                super::tests::queue_rejections(&cx, &client, 1);
            }
            for id in 100..180 {
                peer.result(id, serde_json::json!({}));
            }
            // The whole line is visible, but its flush remains pending.
            peer.0.lock().unwrap().hold_flush = true;
            let mut sending = Box::pin(async {
                if control {
                    client.flush_deferred_controls(&cx).await.unwrap();
                    None
                } else {
                    Some(
                        client
                            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                            .await
                            .unwrap(),
                    )
                }
            });
            assert!(poll_once(sending.as_mut()).await.is_pending());
            let mut seen = executor.take_uncorrelated_responses();
            assert!((1..=64).contains(&seen.len()));
            let before = peer.0.lock().unwrap().output.clone();
            assert_eq!(peer.messages().len(), 2);
            peer.resume();
            let sent = sending.await;
            assert_eq!(peer.0.lock().unwrap().output, before);
            let mut owner = if let Some(owner) = sent {
                owner
            } else {
                assert!(matches!(
                    &peer.messages()[1],
                    JsonRpcMessage::Response(reply)
                        if reply.id == Some(RequestId::Number(99)) && reply.error.is_some()
                ));
                client
                    .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                    .await
                    .unwrap()
            };
            peer.result(2, tools());
            final_result(&cx, &mut client, &mut owner).await;
            seen.extend(client.take_uncorrelated_responses());
            assert_eq!(seen.len(), 80);
            for (id, reply) in (100..180).zip(seen) {
                assert_eq!(reply.id, Some(RequestId::Number(id)));
            }
        }
    });
}

fn queue_control_backlog(
    cx: &Cx,
    client: &AsyncStdioClient,
) -> Result<(), Box<dyn std::error::Error>> {
    for id in 100..180_i64 {
        let source = serde_json::to_vec(&JsonRpcRequest::new(
            "roots/list",
            Some(serde_json::json!({})),
            id,
        ))?;
        client
            .executor
            .drive_frame(cx, ReceivedTransportFrame::admit(source)?)?;
    }
    Ok(())
}

#[test]
fn async_stdio_client_yields_while_flushing_a_ready_control_backlog() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        queue_control_backlog(&cx, &client).unwrap();
        let mut flushing = Box::pin(client.flush_deferred_controls(&cx));
        assert!(poll_once(flushing.as_mut()).await.is_pending());
        assert!((2..=65).contains(&peer.messages().len()));
        flushing.await.unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), 81);
        for (id, message) in (100..180).zip(messages.iter().skip(1)) {
            assert!(matches!(
                message,
                JsonRpcMessage::Response(reply)
                    if reply.id == Some(RequestId::Number(id))
                        && reply.error.as_ref().unwrap().code.as_i32() == Some(-32601)
            ));
        }
        assert!(!client.has_pending_protocol_work());
    });
}

#[test]
fn async_stdio_client_cancel_at_batch_yield_leaves_next_control_unselected() {
    run(|cx| async move {
        for resume in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            queue_control_backlog(&cx, &client).unwrap();
            let stopped = McpRequestCancellation::new();
            let mut sending =
                Box::pin(client.execute_core(&cx, &stopped, "tools/list", serde_json::json!({})));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            let sent = peer.messages().len();
            assert!((3..=66).contains(&sent));
            stopped.cancel();
            if resume {
                assert_eq!(
                    sending.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
            } else {
                drop(sending);
            }
            assert_eq!(peer.messages().len(), sent);

            // Resuming a stopped call must leave the same queue as dropping
            // it at the yield. The next control has never owned the writer.
            client.cancel(&cx, &mut sibling).unwrap();
            let mut next = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let messages = peer.messages();
            assert_eq!(messages.len(), 84);
            assert!(matches!(
                &messages[sent],
                JsonRpcMessage::Request(cancel)
                    if cancel.method == "notifications/cancelled"
                        && cancel.params.as_ref().unwrap()["requestId"] == 2
            ));
            let remaining = &messages[sent + 1..messages.len() - 1];
            let replies = messages[2..sent].iter().chain(remaining);
            for (id, message) in (100..180).zip(replies) {
                assert!(matches!(
                    message,
                    JsonRpcMessage::Response(reply)
                        if reply.id == Some(RequestId::Number(id))
                            && reply.error.as_ref().unwrap().code.as_i32() == Some(-32601)
                ));
            }
            assert!(matches!(
                messages.last(),
                Some(JsonRpcMessage::Request(request))
                    if request.method == "tools/list"
                        && request.id.as_ref() == Some(next.request_id())
            ));
            assert_eq!(next.request_id(), &RequestId::Number(3));
            peer.result(3, tools());
            final_result(&cx, &mut client, &mut next).await;
            let cancelled = client
                .next_event(&cx, &live, &mut sibling)
                .await
                .unwrap_err();
            assert_eq!(cancelled.code, McpErrorCode::RequestCancelled);
            assert!(
                client
                    .next_event(&cx, &live, &mut sibling)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(peer.messages().len(), messages.len());
            assert!(!client.is_closed());
        }
    });
}

#[test]
fn async_stdio_proxy_yields_during_a_burst_of_reverse_requests() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let ids = 100..180_i64;
        let count = ids.clone().count();
        for id in ids.clone() {
            peer.input(&format!(
                "{}\n",
                serde_json::json!({"jsonrpc":"2.0","id":id,"method":"roots/list","params":{}}),
            ));
        }
        // Both byte handles are ready. Retrying the staged frame after
        // each control must not reset the driver's cooperative read budget.
        let mut sending = Box::pin(proxy_list(&cx, &mut client, &live));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        let first_turn = peer.messages();
        assert!((2..=count).contains(&first_turn.len()));
        let mut owner = sending.await.unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), count + 2);
        for (id, message) in ids.zip(messages.iter().skip(1)) {
            assert!(matches!(
                message,
                JsonRpcMessage::Response(reply)
                    if reply.id == Some(RequestId::Number(id)) && reply.error.is_some()
            ));
        }
        assert!(matches!(
            messages.last(),
            Some(JsonRpcMessage::Request(request))
                if request.id == Some(RequestId::Number(2)) && request.method == "tools/list"
        ));
        peer.result(2, tools());
        assert!(matches!(
            final_result(&cx, &mut client, &mut owner).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
    });
}

#[test]
fn async_stdio_client_unsent_write_yields_to_sibling_cancellation() {
    run(|cx| async move {
        for (budget, during_read) in [(0, false), (7, false), (0, true), (7, true)] {
            let (mut client, peer) = connect(&cx).await;
            let original = McpRequestCancellation::new();
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &original, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            peer.0.lock().unwrap().write_budget = Some(budget);
            let mut sending = Box::pin(async {
                if during_read {
                    proxy_list(&cx, &mut client, &live).await
                } else {
                    client
                        .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                        .await
                }
            });
            assert!(poll_once(sending.as_mut()).await.is_pending());
            if during_read {
                peer.0.lock().unwrap().cancel_on_idle_read = Some(original.clone());
            } else {
                original.cancel();
            }
            peer.resume();
            let mut owner = sending.await.unwrap();
            assert!(original.is_cancel_requested());
            client.flush_deferred_controls(&cx).await.unwrap();
            let messages = peer.messages();
            assert_eq!(messages.len(), 4);
            let (control, request) = if budget == 0 { (2, 3) } else { (3, 2) };
            assert!(matches!(
                &messages[control],
                JsonRpcMessage::Request(notice)
                    if notice.method == "notifications/cancelled"
                        && notice.id.is_none()
                        && notice.params.as_ref().unwrap()["requestId"] == 2
            ));
            assert!(matches!(
                &messages[request],
                JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(3))
            ));
            let failure = client
                .next_event(&cx, &live, &mut sibling)
                .await
                .unwrap_err();
            assert_eq!(failure.code, McpErrorCode::RequestCancelled);
            assert!(!live.is_cancel_requested());
            peer.result(3, tools());
            assert!(matches!(
                final_result(&cx, &mut client, &mut owner).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert_eq!(peer.messages().len(), 4);
        }
    });
}

#[test]
fn async_stdio_proxy_abandoned_control_resumes_without_a_phantom_request() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let before = peer.0.lock().unwrap().output.len();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        peer.0.lock().unwrap().write_budget = Some(7);
        let mut sending = Box::pin(proxy_list(&cx, &mut client, &live));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
        drop(sending);
        peer.assert_handles_dropped(false);
        assert!(client.executor.pending_records().is_empty());
        assert!(client.executor.has_external_controls(&cx).unwrap());
        assert!(client.take_cancellation_events().is_empty());

        // Resuming must finish the partial control, then reuse ID 2 for
        // this different method. No byte from tools/list may be replayed.
        peer.resume();
        let mut owner = client
            .execute_core(
                &cx,
                &live,
                "tools/call",
                serde_json::json!({"name":"retry","arguments":{}}),
            )
            .await
            .unwrap();
        assert_eq!(owner.request_id(), &RequestId::Number(2));
        let messages = peer.messages();
        assert_eq!(messages.len(), 3);
        assert!(matches!(
            &messages[1],
            JsonRpcMessage::Response(response)
                if response.id == Some(RequestId::Number(99)) && response.error.is_some()
        ));
        assert!(matches!(
            &messages[2],
            JsonRpcMessage::Request(request)
                if request.method == "tools/call" && request.id == Some(RequestId::Number(2))
        ));
        assert!(!client.executor.has_external_controls(&cx).unwrap());
        peer.result(2, serde_json::json!({"resultType":"complete","content":[]}));
        assert!(matches!(
            final_result(&cx, &mut client, &mut owner).await,
            CoreResult::Final(FinalCoreResult::ToolsCall { .. })
        ));
    });
}

#[test]
fn async_stdio_client_buffered_sibling_reply_precedes_a_resumed_write() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut first = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        // The first short write yields once. While it is suspended, one read
        // supplies both the sibling result and a premature reply for ID 3.
        peer.0.lock().unwrap().next_write_limit = Some(7);
        peer.result(2, tools());
        peer.result(3, serde_json::json!({"before":true}));
        let mut second = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(peer.messages().len(), 3);
        let replies = client.take_uncorrelated_responses();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].id, Some(RequestId::Number(3)));
        assert_eq!(replies[0].result.as_ref().unwrap()["before"], true);
        assert!(matches!(
            final_result(&cx, &mut client, &mut first).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        peer.result(3, tools());
        assert!(matches!(
            final_result(&cx, &mut client, &mut second).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
    });
}

#[test]
fn async_stdio_client_drains_only_unowned_and_duplicate_results() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut first = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.result(2, tools());
        assert!(matches!(
            final_result(&cx, &mut client, &mut first).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        let mut cancelled = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        client.cancel(&cx, &mut cancelled).unwrap();
        let mut current = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(cancelled.request_id(), &RequestId::Number(3));
        assert_eq!(current.request_id(), &RequestId::Number(4));

        // 2.00 aliases a completed ID. The string "4" has no owner.
        peer.input(concat!(
            r#"{"jsonrpc":"2.0","id":2.00,"result":{"kind":"private-duplicate"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":"4","error":{"code":-32601,"message":"foreign"}}"#,
            "\n",
        ));
        peer.result(3, tools());
        peer.result(4, tools());
        assert!(client.take_uncorrelated_responses().is_empty());
        assert!(matches!(
            final_result(&cx, &mut client, &mut current).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        assert!(!format!("{current:?}").contains("private-duplicate"));
        let replies = client.take_uncorrelated_responses();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0].id, Some(RequestId::Integer("2.00".to_owned())));
        assert_eq!(
            replies[0].result.as_ref().unwrap()["kind"],
            "private-duplicate"
        );
        assert_eq!(replies[1].id, Some(RequestId::String("4".to_owned())));
        assert_eq!(replies[1].error.as_ref().unwrap().message, "foreign");
        assert!(client.take_uncorrelated_responses().is_empty());
        let error = client
            .next_event(&cx, &live, &mut cancelled)
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert!(
            client
                .next_event(&cx, &live, &mut cancelled)
                .await
                .unwrap()
                .is_none()
        );
        client.close(&cx).unwrap();
    });
}

#[test]
fn async_stdio_client_multiplexes_exact_results_progress_and_subscriptions() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut subscription = client
            .subscribe(&cx, &live, crate::SubscriptionFilter::default())
            .await
            .unwrap();
        let mut first = client
            .execute_core(
                &cx,
                &live,
                "tools/call",
                serde_json::json!({
                    "name":"first", "arguments":{}, "_meta":{"progressToken":"native-work"}
                }),
            )
            .await
            .unwrap();
        let mut second = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(subscription.request_id(), &RequestId::Number(2));
        assert_eq!(first.request_id(), &RequestId::Number(3));
        assert_eq!(second.request_id(), &RequestId::Number(4));
        peer.input(concat!(
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{\"notifications\":{},\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":2}}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"native-work\",\"progress\":9007199254740993}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"resultType\":\"complete\",\"tools\":[],\"ttlMs\":0,\"cacheScope\":\"private\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"resultType\":\"complete\",\"content\":[],\"com.example/exact\":7.30e-2}}\n",
        ));
        assert!(matches!(
            client.next_event(&cx, &live, &mut first).await.unwrap(),
            Some(AsyncStdioRequestEvent::Notification(_))
        ));
        assert!(
            final_result(&cx, &mut client, &mut first)
                .await
                .encode()
                .unwrap()
                .contains("7.30e-2")
        );
        assert!(matches!(
            final_result(&cx, &mut client, &mut second).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        assert!(matches!(
            client
                .next_subscription_event(&cx, &live, &mut subscription)
                .await
                .unwrap(),
            Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
        ));
        client.close(&cx).unwrap();
        let wire = peer.0.lock().unwrap();
        assert!(wire.read_dropped && wire.write_dropped);
    });
}

#[test]
fn async_stdio_client_stopped_blocked_writer_leaves_sibling_input_unread() {
    run(|cx| async move {
        for (control, stop) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            if control {
                peer.input(
                    "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n",
                );
                client.drive_once(&cx, &live).await.unwrap();
            }
            let token = McpRequestCancellation::new();
            peer.result(2, tools());
            let (input, output) = {
                let mut wire = peer.0.lock().unwrap();
                wire.write_budget = Some(0);
                wire.cancel_on_blocked_write = stop.then(|| token.clone());
                (wire.input.clone(), wire.output.clone())
            };
            let mut sending =
                Box::pin(client.execute_core(&cx, &token, "tools/list", serde_json::json!({})));
            if !stop {
                // A live blocked writer still drives sibling ingress.
                assert!(poll_once(sending.as_mut()).await.is_pending());
                assert!(peer.0.lock().unwrap().input.is_empty());
                token.cancel();
            }
            assert_eq!(
                sending.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            {
                let wire = peer.0.lock().unwrap();
                if stop {
                    assert_eq!(wire.input, input);
                }
                assert_eq!(wire.output, output);
            }
            peer.resume();
            final_result(&cx, &mut client, &mut sibling).await;
            let mut next = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            assert_eq!(next.request_id(), &RequestId::Number(3));
            let messages = peer.messages();
            assert_eq!(messages.len(), 3 + usize::from(control));
            if control {
                assert!(matches!(
                    &messages[2],
                    JsonRpcMessage::Response(reply)
                        if reply.id == Some(RequestId::Number(99)) && reply.error.is_some()
                ));
            }
            peer.result(3, tools());
            final_result(&cx, &mut client, &mut next).await;
            assert!(client.take_uncorrelated_responses().is_empty());
        }
    });
}

#[test]
fn async_stdio_client_unsent_cancel_and_drop_preserve_sibling_and_next_request() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let before = peer.0.lock().unwrap().output.len();
            peer.0.lock().unwrap().write_budget = Some(0);
            let token = McpRequestCancellation::new();
            let mut unsent =
                Box::pin(client.execute_core(&cx, &token, "tools/list", serde_json::json!({})));
            assert!(poll_once(unsent.as_mut()).await.is_pending());
            if cancel {
                token.cancel();
                assert_eq!(
                    unsent.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
            } else {
                drop(unsent);
            }
            assert_eq!(peer.0.lock().unwrap().output.len(), before);
            assert!(!peer.0.lock().unwrap().write_dropped);
            peer.assert_handles_dropped(false);
            assert_eq!(client.executor.pending_records().len(), 1);
            assert_eq!(
                client.executor.pending_records()[0].request_id,
                *sibling.request_id()
            );
            peer.resume();
            peer.result(2, tools());
            final_result(&cx, &mut client, &mut sibling).await;
            peer.result(3, tools());
            client.list_tools(&cx, &live, None).await.unwrap();
            assert_eq!(
                peer.messages().len(),
                3,
                "unsent work must emit no cancellation or stale frame"
            );
        }
    });
}

#[test]
fn async_stdio_client_partial_write_drop_fails_siblings_without_appending_another_frame() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut sibling = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        let before = peer.0.lock().unwrap().output.len();
        peer.0.lock().unwrap().write_budget = Some(7);
        let mut sending =
            Box::pin(client.execute_core(&cx, &live, "tools/list", serde_json::json!({})));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
        drop(sending);
        assert!(peer.0.lock().unwrap().write_dropped);
        peer.assert_handles_dropped(true);
        assert!(client.next_event(&cx, &live, &mut sibling).await.is_err());
        peer.resume();
        assert!(
            client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .is_err()
        );
        assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
        client.close(&cx).unwrap();
        assert!(peer.0.lock().unwrap().read_dropped);
    });
}

#[test]
fn async_stdio_client_dropped_write_releases_only_failed_listener_queues() {
    run(|cx| async move {
        for (budget, teardown) in [(0, false), (7, false), (0, true), (7, true)] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut ended = client
                .subscribe(&cx, &live, crate::SubscriptionFilter::default())
                .await
                .unwrap();
            let mut pending = client
                .subscribe(&cx, &live, crate::SubscriptionFilter::default())
                .await
                .unwrap();
            for id in [2, 3] {
                let ack = serde_json::json!({
                    "jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
                    "params":{
                        "notifications":{},
                        "_meta":{"io.modelcontextprotocol/subscriptionId":id}
                    }
                });
                peer.input(&format!("{ack}\n"));
            }
            let meta = serde_json::json!({"io.modelcontextprotocol/subscriptionId":2});
            if teardown {
                let cancelled = serde_json::json!({
                    "jsonrpc":"2.0", "method":"notifications/cancelled",
                    "params":{"requestId":2, "_meta":meta}
                });
                peer.input(&format!("{cancelled}\n"));
            } else {
                peer.result(2, serde_json::json!({"resultType":"complete", "_meta":meta}));
            }
            client.drive_once(&cx, &live).await.unwrap();
            let elected_bytes = client.subscriptions.queued_event_bytes();
            assert!(elected_bytes > 0);
            client.drive_once(&cx, &live).await.unwrap();
            client.drive_once(&cx, &live).await.unwrap();
            let both = client.subscriptions.queued_event_bytes();
            assert!(both > elected_bytes);

            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.write_budget = Some(budget);
                wire.output.clone()
            };
            let mut sending =
                Box::pin(client.execute_core(&cx, &live, "tools/list", serde_json::json!({})));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            drop(sending);
            // Observe Drop itself, before polling either owner can reclaim data.
            let partial = budget != 0;
            assert_eq!(
                client.subscriptions.queued_event_bytes(),
                if partial { elected_bytes } else { both }
            );
            peer.assert_handles_dropped(partial);
            let stopped = peer.0.lock().unwrap().output.clone();
            assert!(stopped.starts_with(&before));
            assert_eq!(stopped.len(), before.len() + budget);
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &live, &mut ended)
                    .await
                    .unwrap(),
                Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
            ));
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &live, &mut ended)
                    .await
                    .unwrap(),
                Some(AsyncStdioSubscriptionEvent::Terminal)
            ));
            assert_eq!(ended.terminal_result().is_none(), teardown);
            let event = client
                .next_subscription_event(&cx, &live, &mut pending)
                .await;
            if partial {
                assert_eq!(event.unwrap_err().code, McpErrorCode::InternalError);
            } else {
                assert!(matches!(
                    event.unwrap(),
                    Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
                ));
            }
            assert_eq!(client.subscriptions.queued_event_bytes(), 0);
            assert_eq!(peer.0.lock().unwrap().output, stopped);
        }
    });
}

#[test]
fn async_stdio_client_cancelled_idle_probe_skips_cache_accounting() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut page = tools();
        page["ttlMs"] = serde_json::json!(60_000);
        peer.result(2, page);
        client.list_tools(&cx, &live, None).await.unwrap();
        let before = client.final_result_cache_stats();
        assert_eq!(before.fills, 1);
        let retained = client.subscriptions.final_result_cache.retained_size();
        assert_eq!(retained.0, 1);
        assert!(retained.1 > 0);
        let stopped = McpRequestCancellation::new();
        peer.0.lock().unwrap().cancel_on_idle_read = Some(stopped.clone());
        let error = client.list_tools(&cx, &stopped, None).await.unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert!(stopped.is_cancel_requested());
        assert_eq!(client.final_result_cache_stats(), before);
        let cache = &client.subscriptions.final_result_cache;
        assert_eq!(cache.retained_size(), retained);
        assert!(matches!(
            client.list_tools(&cx, &live, None).await.unwrap(),
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        assert_eq!(client.final_result_cache_stats().hits, before.hits + 1);
        assert_eq!(peer.messages().len(), 2);
        assert!(!client.is_closed());
    });
}

#[test]
fn async_stdio_client_terminal_cache_probe_releases_both_handles() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut page = tools();
        page["ttlMs"] = serde_json::json!(60_000);
        peer.result(2, page);
        client.list_tools(&cx, &live, None).await.unwrap();
        client.list_tools(&cx, &live, None).await.unwrap();
        let stats = client.final_result_cache_stats();
        assert_eq!(stats.hits, 1);
        let cache = &client.subscriptions.final_result_cache;
        let set = crate::FinalCacheResultSet::Tools;
        let generation = cache.begin_fetch(&set);
        let (entries, bytes) = cache.retained_size();
        assert_eq!(entries, 1);
        assert!(bytes > 0);
        peer.assert_handles_dropped(false);
        let before = peer.0.lock().unwrap().output.clone();

        peer.input("{malformed}\n");
        let error = client.list_tools(&cx, &live, None).await.unwrap_err();
        assert_eq!(error.message, crate::TRANSPORT_CODEC_ERROR);
        assert!(client.is_closed());
        peer.assert_handles_dropped(true);
        let cache = &client.subscriptions.final_result_cache;
        assert_eq!(cache.retained_size(), (0, 0));
        assert_ne!(cache.begin_fetch(&set), generation);
        assert!(client.final_result_cache_enabled());
        assert_eq!(client.final_result_cache_stats(), stats);
        assert_eq!(peer.0.lock().unwrap().output, before);
    });
}

#[test]
fn async_stdio_client_full_listener_queue_cannot_hide_catalog_changes() {
    run(|cx| async move {
        for full in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = client
                .subscribe(
                    &cx,
                    &token,
                    crate::SubscriptionFilter {
                        tools_list_changed: Some(true),
                        prompts_list_changed: Some(true),
                        ..crate::SubscriptionFilter::default()
                    },
                )
                .await
                .unwrap();
            let meta = serde_json::json!({"io.modelcontextprotocol/subscriptionId":2});
            let ack = serde_json::json!({
                "jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
                "params":{"_meta":meta, "notifications":{
                    "toolsListChanged":true, "promptsListChanged":true
                }}
            });
            peer.input(&format!("{ack}\n"));
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
            ));
            let mut cached = tools();
            cached["ttlMs"] = serde_json::json!(60_000);
            peer.result(3, cached);
            client.list_tools(&cx, &token, None).await.unwrap();
            assert_eq!(client.final_result_cache_stats().fills, 1);

            // An ordinary request drives the listener without draining its
            // data. Only the last frame changes the cached tools catalog.
            let mut driving = client
                .execute_core(&cx, &token, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let change = |method: &str| {
                let event = serde_json::json!({
                    "jsonrpc":"2.0", "method":method, "params":{"_meta":meta}
                });
                format!("{event}\n")
            };
            let count = if full { 256 } else { 255 };
            peer.input(&change("notifications/prompts/list_changed").repeat(count));
            peer.input(&change("notifications/tools/list_changed"));
            peer.result(4, tools());
            assert!(matches!(
                final_result(&cx, &mut client, &mut driving).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert_eq!(client.subscriptions.catalog_generation("tools/list"), 1);
            assert_eq!(
                client.subscriptions.catalog_generation("prompts/list"),
                count as u64
            );
            let stats = client.final_result_cache_stats();
            assert_eq!(stats.invalidations, count as u64 + 1);
            if full {
                let error = owner.try_next_event(&cx, &token).unwrap_err();
                assert_eq!(error.message, "Memory subscription event queue is full");
                client.flush_deferred_controls(&cx).await.unwrap();
                assert_eq!(peer.messages().len(), 5);
                assert!(matches!(
                    peer.messages().last(),
                    Some(JsonRpcMessage::Request(control))
                        if control.method == "notifications/cancelled"
                            && control.params.as_ref().unwrap()["requestId"] == 2
                ));
            } else {
                for _ in 0..count {
                    assert!(matches!(
                        owner.try_next_event(&cx, &token).unwrap(),
                        Some(AsyncStdioSubscriptionEvent::Notification(event))
                            if event.method() == "notifications/prompts/list_changed"
                    ));
                }
                assert!(matches!(
                    owner.try_next_event(&cx, &token).unwrap(),
                    Some(AsyncStdioSubscriptionEvent::Notification(event))
                        if event.method() == "notifications/tools/list_changed"
                ));
                assert_eq!(peer.messages().len(), 4);
            }
            assert_eq!(client.subscriptions.queued_event_bytes(), 0);
            peer.result(5, tools());
            client.list_tools(&cx, &token, None).await.unwrap();
            assert_eq!(client.final_result_cache_stats().hits, 0);
            assert!(matches!(
                peer.messages().last(),
                Some(JsonRpcMessage::Request(request))
                    if request.method == "tools/list" && request.id == Some(RequestId::Number(5))
            ));
            client.close(&cx).unwrap();
        }
    });
}

#[test]
fn async_stdio_client_partial_invalidation_prevents_cache_replay() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let page = |name: &str| {
            let mut result = tools();
            result["ttlMs"] = serde_json::json!(60_000);
            result["tools"] = serde_json::json!([{"name":name,"inputSchema":{"type":"object"}}]);
            result
        };
        let name = |result: CoreResult| {
            let value: Value = serde_json::from_str(&result.encode().unwrap()).unwrap();
            value["tools"][0]["name"].as_str().unwrap().to_owned()
        };

        peer.result(2, page("before"));
        for _ in 0..2 {
            let result = client.list_tools(&cx, &live, None).await.unwrap();
            assert_eq!(name(result), "before");
        }
        assert_eq!(peer.messages().len(), 2);
        assert_eq!(client.final_result_cache_stats().hits, 1);

        peer.input(r#"{"jsonrpc":"2.0","method":"notifications/tools/list_"#);
        {
            let mut refresh = pin!(client.list_tools(&cx, &live, None));
            assert!(poll_once(refresh.as_mut()).await.is_pending());
            assert!(matches!(
                &peer.messages()[2],
                JsonRpcMessage::Request(request)
                    if request.method == "tools/list" && request.id == Some(RequestId::Number(3))
            ));
            peer.input("changed\",\"params\":{}}\n");
            peer.result(3, page("during"));
            assert_eq!(name(refresh.await.unwrap()), "during");
        }
        let events = client.take_server_notifications();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].method, "notifications/tools/list_changed");
        let stats = client.final_result_cache_stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.invalidations, 1);
        assert_eq!(stats.fills, 1, "the invalidation fenced the in-flight fill");

        peer.result(4, page("after"));
        for _ in 0..2 {
            let result = client.list_tools(&cx, &live, None).await.unwrap();
            assert_eq!(name(result), "after");
        }
        assert_eq!(peer.messages().len(), 4);
        assert_eq!(client.final_result_cache_stats().hits, 2);
        assert_eq!(client.final_result_cache_stats().fills, 2);
        assert!(client.take_server_notifications().is_empty());
        client.close(&cx).unwrap();
    });
}

#[test]
fn async_stdio_client_dropped_receive_retains_partial_exact_response() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut request = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.input(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resultType\":\"complete\",\"tools\":[",
        );
        let mut waiting = Box::pin(client.next_event(&cx, &live, &mut request));
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        drop(waiting);
        peer.input("],\"ttlMs\":0,\"cacheScope\":\"private\",\"com.example/exact\":1.0000e+03}}\n");
        assert!(
            final_result(&cx, &mut client, &mut request)
                .await
                .encode()
                .unwrap()
                .contains("1.0000e+03")
        );
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_client_cache_lifetime_starts_at_response_ingress_during_flush() {
    run(|cx| async move {
        for ttl in [5, 60_000] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let executor = client.executor.clone();
            peer.0.lock().unwrap().hold_flush = true;
            {
                let mut first = pin!(client.list_tools(&cx, &live, None));
                assert!(poll_once(first.as_mut()).await.is_pending());
                let mut page = tools();
                page["ttlMs"] = serde_json::json!(ttl);
                peer.result(2, page.clone());
                assert!(poll_once(first.as_mut()).await.is_pending());
                assert!(executor.pending_records().is_empty());
                // The response has won, but the send is still waiting to flush.
                asupersync::time::sleep(cx.now(), Duration::from_millis(30)).await;
                peer.resume();
                let result = first.await.unwrap();
                let value: Value = serde_json::from_str(&result.encode().unwrap()).unwrap();
                assert_eq!(value, page, "the original peer response stays intact");
            }

            {
                let mut next = pin!(client.list_tools(&cx, &live, None));
                let polled = poll_once(next.as_mut()).await;
                if ttl == 5 {
                    assert!(polled.is_pending());
                    assert!(matches!(
                        &peer.messages()[2],
                        JsonRpcMessage::Request(request)
                            if request.method == "tools/list"
                                && request.id == Some(RequestId::Number(3))
                    ));
                    peer.result(3, tools());
                    let fresh = next.await.unwrap();
                    let value: Value = serde_json::from_str(&fresh.encode().unwrap()).unwrap();
                    assert_eq!(value, tools());
                } else {
                    assert!(matches!(polled, Poll::Ready(Ok(_))));
                    assert_eq!(peer.messages().len(), 2);
                }
            }
            let stats = client.final_result_cache_stats();
            assert_eq!(stats.hits, u64::from(ttl != 5));
            assert_eq!(stats.stale, u64::from(ttl == 5));
            client.close(&cx).unwrap();
        }
    });
}

#[test]
fn async_stdio_client_admits_replies_and_progress_only_after_the_complete_line() {
    const PROGRESS: &str = concat!(
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"work","progress":1}}"#,
        "\n",
    );
    run(|cx| async move {
        for limit in [0, 7] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let executor = client.executor.clone();
            let before = peer.0.lock().unwrap().output.len();
            {
                let mut wire = peer.0.lock().unwrap();
                wire.write_budget = Some(limit);
                wire.hold_flush = true;
            }
            let mut sending = Box::pin(assert_send(client.execute_core(
                &cx,
                &live,
                "tools/call",
                serde_json::json!({
                    "name":"work", "arguments":{}, "_meta":{"progressToken":"work"}
                }),
            )));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            peer.input(PROGRESS);
            peer.input(concat!(
                r#"{"jsonrpc":"2.0","id":3.00,"result":{"premature":true}}"#,
                "\n",
            ));
            peer.result(2, tools());
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert_eq!(peer.0.lock().unwrap().output.len(), before + limit);
            let pending = executor.pending_records();
            assert_eq!(pending.len(), 1, "the sibling must have completed");
            assert_eq!(pending[0].request_id, RequestId::Number(3));
            assert!(!pending[0].send_committed);

            // Let the whole line through but keep flush pending. The same
            // progress value and numeric request ID can now reach the owner.
            peer.0.lock().unwrap().write_budget = None;
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert_eq!(peer.messages().len(), 3);
            peer.input(PROGRESS);
            peer.result(3, serde_json::json!({"resultType":"complete","content":[]}));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert!(executor.pending_records().is_empty());
            peer.resume();
            let mut owner = sending.await.unwrap();
            let unmatched = client.take_uncorrelated_responses();
            assert_eq!(unmatched.len(), 1);
            assert_eq!(unmatched[0].id, Some(RequestId::Integer("3.00".to_owned())));
            assert_eq!(unmatched[0].result.as_ref().unwrap()["premature"], true);
            let notices = client.take_server_notifications();
            assert_eq!(notices.len(), 1);
            assert_eq!(notices[0].params.as_ref().unwrap()["progress"], 1);
            assert!(matches!(
                client.next_event(&cx, &live, &mut owner).await.unwrap(),
                Some(AsyncStdioRequestEvent::Notification(_))
            ));
            assert!(matches!(
                client.next_event(&cx, &live, &mut owner).await.unwrap(),
                Some(AsyncStdioRequestEvent::Result(_))
            ));
            assert!(matches!(
                final_result(&cx, &mut client, &mut sibling).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert!(!client.is_closed());
        }
    });
}

fn log_frame(data: &str) -> String {
    format!(
        "{}\n",
        serde_json::json!({
            "jsonrpc":"2.0", "method":"notifications/message",
            "params":{"level":"info","data":data},
        }),
    )
}

async fn proxy_list(
    cx: &Cx,
    client: &mut AsyncStdioClient,
    cancellation: &McpRequestCancellation,
) -> McpResult<AsyncStdioRequestExecution> {
    let implementation = client.session.modern_client_implementation();
    client
        .execute_core_for_proxy(
            cx,
            cancellation,
            "tools/list",
            serde_json::json!({}),
            &implementation,
            &ClientCapabilities::default(),
        )
        .await
}

#[test]
fn async_stdio_proxy_probes_unread_frames_before_initial_and_resumed_writes() {
    run(|cx| async move {
        for budget in [None, Some(0), Some(7)] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            peer.0.lock().unwrap().write_budget = budget;
            let mut sending = Box::pin(proxy_list(&cx, &mut client, &live));
            if budget.is_some() {
                assert!(poll_once(sending.as_mut()).await.is_pending());
            }
            // The old result and a log prefix become readable at the same
            // time as the writer. The suffix needs the outgoing delimiter.
            peer.result(2, tools());
            let old = log_frame("old");
            let (prefix, suffix) = old.split_at(12);
            peer.input(prefix);
            peer.resume();
            let mut owner = sending.await.unwrap();
            assert_eq!(owner.request_id(), &RequestId::Number(2));
            assert_eq!(peer.messages().len(), 2);
            let unmatched = client.take_uncorrelated_responses();
            assert_eq!(unmatched.len(), 1);
            assert_eq!(unmatched[0].id, Some(RequestId::Number(2)));
            peer.input(suffix);
            peer.input(&log_frame("live"));
            peer.result(2, tools());
            let mut observed = Vec::new();
            let event = client
                .next_event_with_server_notifications(&cx, &live, &mut owner, &mut |notice| {
                    observed.push(notice.params.unwrap()["data"].clone());
                })
                .await
                .unwrap();
            assert!(matches!(event, Some(AsyncStdioRequestEvent::Result(_))));
            assert_eq!(observed, ["live"]);
            let retained = client.take_server_notifications();
            assert_eq!(retained.len(), 1);
            assert_eq!(retained[0].params.as_ref().unwrap()["data"], "old");
            assert!(client.take_uncorrelated_responses().is_empty());
        }
    });
}

#[test]
fn async_stdio_proxy_ignores_unread_logs_across_read_turns() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            // Blank input alone crosses a cooperative codec yield. There
            // is no unfinished JSON prefix to protect the log that follows.
            peer.input(&" ".repeat(80 * 1024));
            peer.input("\n");
            peer.input(&log_frame("queued"));
            let mut sending = Box::pin(proxy_list(&cx, &mut client, &token));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert_eq!(peer.messages().len(), 1);
            let live = McpRequestCancellation::new();
            let mut owner = if cancel {
                token.cancel();
                assert_eq!(
                    sending.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(peer.messages().len(), 1);
                assert!(client.executor.pending_records().is_empty());
                assert!(!client.executor.has_external_controls(&cx).unwrap());
                proxy_list(&cx, &mut client, &live).await.unwrap()
            } else {
                sending.await.unwrap()
            };
            assert_eq!(owner.request_id(), &RequestId::Number(2));
            assert_eq!(peer.messages().len(), 2);
            peer.result(2, tools());
            let mut observed = Vec::new();
            let event = client
                .next_event_with_server_notifications(&cx, &live, &mut owner, &mut |notice| {
                    observed.push(notice);
                })
                .await
                .unwrap();
            assert!(matches!(event, Some(AsyncStdioRequestEvent::Result(_))));
            assert!(observed.is_empty());
            let retained = client.take_server_notifications();
            assert_eq!(retained.len(), 1);
            assert_eq!(retained[0].params.as_ref().unwrap()["data"], "queued");
        }
    });
}

#[test]
fn async_stdio_proxy_rechecks_cancellation_and_routes_an_inline_reply_before_flush() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let stopped = McpRequestCancellation::new();
        let before = {
            let mut wire = peer.0.lock().unwrap();
            wire.cancel_on_idle_read = Some(stopped.clone());
            wire.output.clone()
        };
        let error = proxy_list(&cx, &mut client, &stopped).await.unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert!(stopped.is_cancel_requested());
        assert_eq!(peer.0.lock().unwrap().output, before);
        assert!(client.executor.pending_records().is_empty());
        assert!(!client.executor.has_external_controls(&cx).unwrap());
        peer.assert_handles_dropped(false);

        let live = McpRequestCancellation::new();
        {
            let mut wire = peer.0.lock().unwrap();
            wire.hold_flush = true;
            wire.reply_on_delimiter = Some(format!(
                "{}\n",
                serde_json::json!({"jsonrpc":"2.0","id":2,"result":tools()}),
            ));
        }
        let mut sending = Box::pin(proxy_list(&cx, &mut client, &live));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        {
            let wire = peer.0.lock().unwrap();
            assert!(wire.reply_on_delimiter.is_none());
            assert!(wire.input.is_empty());
        }
        peer.resume();
        let mut owner = sending.await.unwrap();
        assert_eq!(owner.request_id(), &RequestId::Number(2));
        assert!(matches!(
            final_result(&cx, &mut client, &mut owner).await,
            CoreResult::Final(FinalCoreResult::ToolsList { .. })
        ));
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_proxy_terminal_ingress_prevents_publication() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let before = peer.0.lock().unwrap().output.clone();
        peer.input("{malformed}\n");
        let error = proxy_list(&cx, &mut client, &McpRequestCancellation::new())
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert_eq!(error.message, crate::TRANSPORT_CODEC_ERROR);
        assert_eq!(peer.0.lock().unwrap().output, before);
        assert!(client.executor.pending_records().is_empty());
        assert!(client.take_cancellation_events().is_empty());
        assert!(client.is_closed());
        peer.assert_handles_dropped(true);

        // The 64th frame is syntactically valid but has no response ID.
        // Its terminal election must win before the proxy's batch yield.
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let before = peer.0.lock().unwrap().output.clone();
        peer.input(&log_frame("earlier").repeat(63));
        peer.input(concat!(
            r#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"invalid"}}"#,
            "\n",
        ));
        let mut sending = Box::pin(proxy_list(&cx, &mut client, &live));
        assert!(matches!(
            poll_once(sending.as_mut()).await,
            Poll::Ready(Err(error)) if error.code == McpErrorCode::InvalidRequest
                && error.message == "Peer response omitted a request ID"
        ));
        peer.assert_handles_dropped(true);
        drop(sending);
        assert_eq!(peer.0.lock().unwrap().output, before);
        assert!(client.executor.pending_records().is_empty());
        assert!(client.is_closed());
    });
}

#[test]
fn async_stdio_observer_excludes_early_and_late_logs_during_flush() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        {
            let mut wire = peer.0.lock().unwrap();
            wire.write_budget = Some(7);
            wire.hold_flush = true;
        }
        let mut sending =
            Box::pin(client.execute_core(&cx, &live, "tools/list", serde_json::json!({})));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        let split = log_frame("split");
        let (prefix, suffix) = split.split_at(12);
        peer.input(&log_frame("early"));
        peer.input(prefix);
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert!(peer.0.lock().unwrap().input.is_empty());

        // Finish the outgoing line. While flush is still blocked the reader
        // can see a stale suffix, a live log, a result and a later log.
        peer.0.lock().unwrap().write_budget = None;
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert_eq!(peer.messages().len(), 2);
        peer.input(suffix);
        peer.input(&log_frame("live"));
        peer.result(2, tools());
        peer.input(&log_frame("late"));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert!(peer.0.lock().unwrap().input.is_empty());
        peer.resume();
        let mut owner = sending.await.unwrap();
        let mut observed = Vec::new();
        let event = client
            .next_event_with_server_notifications(&cx, &live, &mut owner, &mut |notice| {
                observed.push(notice.params.unwrap()["data"].clone());
            })
            .await
            .unwrap();
        assert!(matches!(event, Some(AsyncStdioRequestEvent::Result(_))));
        assert_eq!(observed, [serde_json::json!("live")]);
        let retained: Vec<_> = client
            .take_server_notifications()
            .into_iter()
            .map(|notice| notice.params.unwrap()["data"].clone())
            .collect();
        assert_eq!(retained, ["early", "split", "late"]);
        assert!(client.take_server_notifications().is_empty());
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_observer_stop_preserves_undelivered_logs_and_elected_results() {
    run(|cx| async move {
        // A pending call still watches its original owner. Once the result
        // wins, only the current waiter can stop delivery of the queued logs.
        for (elected, cancel_origin) in [(false, false), (false, true), (true, false)] {
            let (mut client, peer) = connect(&cx).await;
            let origin = McpRequestCancellation::new();
            peer.0.lock().unwrap().hold_flush = true;
            let mut sending =
                Box::pin(client.execute_core(&cx, &origin, "tools/list", serde_json::json!({})));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            peer.input(&log_frame("first"));
            peer.input(&log_frame("second"));
            if elected {
                peer.result(2, tools());
            }
            peer.input(&log_frame("third"));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert!(peer.0.lock().unwrap().input.is_empty());
            peer.resume();
            let mut owner = sending.await.unwrap();
            let waiter = McpRequestCancellation::new();
            let stop = if cancel_origin { &origin } else { &waiter };
            let mut observed = Vec::new();
            let event = client
                .next_event_with_server_notifications(&cx, &waiter, &mut owner, &mut |notice| {
                    observed.push(notice.params.unwrap()["data"].clone());
                    stop.cancel();
                })
                .await;
            assert_eq!(observed, ["first"]);
            let retained: Vec<_> = client
                .take_server_notifications()
                .into_iter()
                .map(|notice| notice.params.unwrap()["data"].clone())
                .collect();
            assert_eq!(retained, ["second", "third"]);
            if elected {
                assert!(matches!(
                    event.unwrap(),
                    Some(AsyncStdioRequestEvent::Result(_))
                ));
                assert_eq!(peer.messages().len(), 2);
            } else {
                assert_eq!(event.unwrap_err().code, McpErrorCode::RequestCancelled);
                client.flush_deferred_controls(&cx).await.unwrap();
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, JsonRpcMessage::Request(cancel)]
                        if cancel.method == "notifications/cancelled"
                            && cancel.params.as_ref().unwrap()["requestId"] == 2
                ));
            }
            let live = McpRequestCancellation::new();
            let again = client.next_event(&cx, &live, &mut owner).await.unwrap();
            assert!(again.is_none());
            assert!(!client.is_closed());
        }
    });
}

// Drive another public request to completion so all progress is queued
// before the selected owner gets a turn. No further peer input is needed.
async fn buffer_progress(
    cx: &Cx,
    client: &mut AsyncStdioClient,
    peer: &Peer,
    before_sibling_result: impl FnOnce(),
) {
    use std::fmt::Write as _;

    let live = McpRequestCancellation::new();
    let mut sibling = client
        .execute_core(cx, &live, "tools/list", serde_json::json!({}))
        .await
        .unwrap();
    let mut frames = String::new();
    for progress in 1..=80 {
        let notice = serde_json::json!({
            "jsonrpc":"2.0", "method":"notifications/progress",
            "params":{"progressToken":"buffered","progress":progress},
        });
        writeln!(frames, "{notice}").unwrap();
    }
    peer.input(&frames);
    before_sibling_result();
    peer.result(3, tools());
    assert!(matches!(
        final_result(cx, client, &mut sibling).await,
        CoreResult::Final(FinalCoreResult::ToolsList { .. })
    ));
    assert!(client.take_server_notifications().is_empty());
}

async fn read_buffered_progress(
    cx: &Cx,
    client: &mut AsyncStdioClient,
    waiter: &McpRequestCancellation,
    owner: &mut AsyncStdioRequestExecution,
) -> McpResult<()> {
    for expected in 1..=80 {
        let event = client.next_event(cx, waiter, owner).await?;
        assert!(matches!(
            event,
            Some(AsyncStdioRequestEvent::Notification(notice))
                if notice.params.as_ref().unwrap()["progress"] == expected
        ));
    }
    Ok(())
}

#[test]
fn async_stdio_buffered_progress_yields_before_waiter_cancellation() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut owner = client
                .execute_core(
                    &cx,
                    &live,
                    "tools/list",
                    serde_json::json!({"_meta":{"progressToken":"buffered"}}),
                )
                .await
                .unwrap();
            buffer_progress(&cx, &mut client, &peer, || {}).await;
            let waiter = McpRequestCancellation::new();
            let caller = timerless_caller();
            let mut drain = Box::pin(read_buffered_progress(
                &caller,
                &mut client,
                &waiter,
                &mut owner,
            ));
            assert!(poll_once(drain.as_mut()).await.is_pending());
            if cancel {
                waiter.cancel();
                let error = drain.await.unwrap_err();
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                client.flush_deferred_controls(&cx).await.unwrap();
                assert!(matches!(
                    peer.messages().as_slice(),
                    [_, _, _, JsonRpcMessage::Request(control)]
                        if control.method == "notifications/cancelled"
                            && control.params.as_ref().unwrap()["requestId"] == 2
                ));
            } else {
                drain.await.unwrap();
                peer.result(2, tools());
                assert!(matches!(
                    final_result(&cx, &mut client, &mut owner).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
                assert_eq!(peer.messages().len(), 3);
            }
            let again = client.next_event(&cx, &live, &mut owner).await.unwrap();
            assert!(again.is_none());
            assert!(!client.is_closed());
        }
    });
}

#[test]
fn async_stdio_observer_backlog_yields_without_dequeuing_the_next_log() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut owner = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        let mut expected = Vec::new();
        for id in 0..80 {
            let data = id.to_string();
            peer.input(&log_frame(&data));
            expected.push(Value::String(data));
            client.drive_once(&cx, &live).await.unwrap();
        }
        peer.result(2, tools());
        client.drive_once(&cx, &live).await.unwrap();
        let caller = timerless_caller();
        let mut observed = Vec::new();
        {
            let mut log = |notice: JsonRpcRequest| {
                observed.push(notice.params.unwrap()["data"].clone());
            };
            let waiting =
                client.next_event_with_server_notifications(&caller, &live, &mut owner, &mut log);
            let mut waiting = Box::pin(assert_send(waiting));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
        }
        assert!((1..=64).contains(&observed.len()));
        assert_eq!(observed, &expected[..observed.len()]);
        let event = client
            .next_event_with_server_notifications(&caller, &live, &mut owner, &mut |notice| {
                observed.push(notice.params.unwrap()["data"].clone());
            })
            .await
            .unwrap();
        assert!(matches!(event, Some(AsyncStdioRequestEvent::Result(_))));
        assert_eq!(observed, expected);
        assert!(client.take_server_notifications().is_empty());
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_client_prefix_during_write_cannot_claim_progress() {
    const PREFIX: &str = r#"{"jsonrpc":"2.0","method":"notifications/progress","#;
    const SUFFIX: &str = "\"params\":{\"progressToken\":\"work\",\"progress\":1}}\n";
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let executor = client.executor.clone();
        let live = McpRequestCancellation::new();
        {
            let mut wire = peer.0.lock().unwrap();
            wire.write_budget = Some(7);
            wire.hold_flush = true;
        }
        let mut sending = Box::pin(assert_send(client.execute_core(
            &cx,
            &live,
            "tools/call",
            serde_json::json!({
                "name":"work", "arguments":{}, "_meta":{"progressToken":"work"}
            }),
        )));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        peer.input(PREFIX);
        assert!(poll_once(sending.as_mut()).await.is_pending());
        peer.input(" \t");
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert!(peer.0.lock().unwrap().input.is_empty());
        peer.0.lock().unwrap().write_budget = None;
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert_eq!(peer.messages().len(), 2);

        // Check the first notification before replaying it. Otherwise a
        // duplicate progress value could land in diagnostics either way.
        peer.input(SUFFIX);
        assert!(poll_once(sending.as_mut()).await.is_pending());
        let notices = executor.take_notifications();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].params.as_ref().unwrap()["progressToken"], "work");
        peer.input(PREFIX);
        peer.input(" \t");
        peer.input(SUFFIX);
        peer.result(2, serde_json::json!({"resultType":"complete","content":[]}));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        peer.resume();
        let mut owner = sending.await.unwrap();
        assert!(client.take_server_notifications().is_empty());
        assert!(matches!(
            client.next_event(&cx, &live, &mut owner).await.unwrap(),
            Some(AsyncStdioRequestEvent::Notification(_))
        ));
        assert!(matches!(
            client.next_event(&cx, &live, &mut owner).await.unwrap(),
            Some(AsyncStdioRequestEvent::Result(_))
        ));
    });
}

#[test]
fn async_stdio_client_premature_reply_cannot_tombstone_an_unsent_id() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, peer) = connect(&cx).await;
            let token = McpRequestCancellation::new();
            peer.0.lock().unwrap().write_budget = Some(0);
            let mut sending =
                Box::pin(client.execute_core(&cx, &token, "tools/list", serde_json::json!({})));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            peer.result(2, tools());
            assert!(poll_once(sending.as_mut()).await.is_pending());
            if cancel {
                token.cancel();
                assert_eq!(
                    sending.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
            } else {
                drop(sending);
            }
            assert_eq!(peer.messages().len(), 1);
            assert!(client.executor.pending_records().is_empty());
            assert!(client.take_cancellation_events().is_empty());
            assert!(!client.executor.has_external_controls(&cx).unwrap());
            let unmatched = client.take_uncorrelated_responses();
            assert_eq!(unmatched.len(), 1);
            assert_eq!(unmatched[0].id, Some(RequestId::Number(2)));

            peer.resume();
            let live = McpRequestCancellation::new();
            let mut retry = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            assert_eq!(retry.request_id(), &RequestId::Number(2));
            assert_eq!(peer.messages().len(), 2);
            let mut waiting = Box::pin(client.next_event(&cx, &live, &mut retry));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            peer.result(2, tools());
            assert!(matches!(
                waiting.await.unwrap(),
                Some(AsyncStdioRequestEvent::Result(_))
            ));
            assert!(client.take_uncorrelated_responses().is_empty());
        }
    });
}

#[test]
fn async_stdio_client_early_result_and_progress_survive_uncommitted_flush() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let executor = client.executor.clone();
        peer.0.lock().unwrap().hold_flush = true;
        let mut sending = Box::pin(client.execute_core_with_timeout_policy(
            &cx,
            &live,
            "tools/call",
            serde_json::json!({
                "name":"early", "arguments":{}, "_meta":{"progressToken":"early-progress"}
            }),
            RequestTimeoutPolicy::new(Duration::from_millis(1), Duration::from_millis(2)).unwrap(),
        ));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert!(!executor.pending_records()[0].send_committed);
        executor
            .poll_timeouts_at(&cx, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            executor.pending_records().len(),
            1,
            "response clocks must remain unarmed during publication"
        );
        peer.input(concat!(
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"early-progress\",\"progress\":1}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resultType\":\"complete\",\"content\":[]}}\n",
        ));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert!(executor.pending_records().is_empty());
        peer.resume();
        let mut request = sending.await.unwrap();
        assert!(matches!(
            client.next_event(&cx, &live, &mut request).await.unwrap(),
            Some(AsyncStdioRequestEvent::Notification(_))
        ));
        final_result(&cx, &mut client, &mut request).await;
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_client_subscription_waits_for_the_complete_line() {
    const EVENTS: &str = concat!(
        r#"{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"notifications":{},"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2,"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}"#,
        "\n",
    );
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let executor = client.executor.clone();
        {
            let mut wire = peer.0.lock().unwrap();
            wire.write_budget = Some(0);
            wire.hold_flush = true;
        }
        let filter = crate::SubscriptionFilter::default();
        let mut sending = Box::pin(client.subscribe(&cx, &live, filter));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        let pending = executor.pending_records();
        assert_eq!(pending.len(), 1);
        peer.input(EVENTS);
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert_eq!(executor.pending_records(), pending);
        assert!(executor.terminal_records().is_empty());
        assert!(executor.take_cancellation_events().is_empty());
        assert_eq!(peer.messages().len(), 1);

        peer.0.lock().unwrap().write_budget = None;
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert_eq!(peer.messages().len(), 2);
        peer.input(EVENTS);
        // Once a complete line exists, teardown owns a tombstone even if
        // the writer is still flushing. A late reply must stay retired.
        peer.result(2, serde_json::json!({"resultType":"complete"}));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        assert!(executor.pending_records().is_empty());
        assert!(executor.terminal_records()[0].tombstone);
        peer.resume();
        let mut owner = sending.await.unwrap();
        assert!(client.take_uncorrelated_responses().is_empty());
        assert!(!executor.has_external_controls(&cx).unwrap());
        assert!(matches!(
            client
                .next_subscription_event(&cx, &live, &mut owner)
                .await
                .unwrap(),
            Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
        ));
        assert!(matches!(
            client
                .next_subscription_event(&cx, &live, &mut owner)
                .await
                .unwrap(),
            Some(AsyncStdioSubscriptionEvent::Terminal)
        ));
        assert!(
            client
                .next_subscription_event(&cx, &live, &mut owner)
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn async_stdio_client_prefixed_acknowledgement_cannot_start_a_listener() {
    const PREFIX: &str = r#"{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","#;
    const SUFFIX: &str = concat!(
        r#""params":{"notifications":{},"_meta":{"io.modelcontextprotocol/subscriptionId":3}}}"#,
        "\n",
    );
    run(|cx| async move {
        let (mut client, peer) = client_with_read_ahead(&cx, PREFIX).await;
        let live = McpRequestCancellation::new();
        let mut listener = client
            .subscribe(&cx, &live, crate::SubscriptionFilter::default())
            .await
            .unwrap();
        assert!(listener.try_next_event(&cx, &live).unwrap().is_none());
        assert!(listener.accepted_filter().is_none());
        peer.input(SUFFIX);
        let mut waiting = Box::pin(client.next_subscription_event(&cx, &live, &mut listener));
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        assert!(peer.0.lock().unwrap().input.is_empty());
        peer.input(PREFIX);
        peer.input(SUFFIX);
        peer.result(
            3,
            serde_json::json!({
                "resultType":"complete", "_meta":{"io.modelcontextprotocol/subscriptionId":3}
            }),
        );
        assert!(matches!(
            waiting.await.unwrap(),
            Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
        ));
        assert!(matches!(
            client
                .next_subscription_event(&cx, &live, &mut listener)
                .await
                .unwrap(),
            Some(AsyncStdioSubscriptionEvent::Terminal)
        ));
        assert_eq!(peer.messages().len(), 3);
    });
}

#[test]
fn async_stdio_client_acknowledgement_during_flush_keeps_post_commit_subscription_lifetime() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let executor = client.executor.clone();
        peer.0.lock().unwrap().hold_flush = true;
        let policy =
            crate::SubscriptionTimeoutPolicy::new(Duration::from_secs(1), Duration::from_secs(2))
                .unwrap();
        let mut sending = Box::pin(client.subscribe_with_timeout_policy(
            &cx,
            &live,
            crate::SubscriptionFilter::default(),
            policy,
        ));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        executor
            .poll_timeouts_at(&cx, Instant::now() + Duration::from_secs(3))
            .unwrap();
        assert!(!executor.pending_records()[0].send_committed);
        peer.input("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{\"notifications\":{},\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":2}}}\n");
        assert!(poll_once(sending.as_mut()).await.is_pending());
        let before_commit = Instant::now();
        peer.resume();
        let mut subscription = sending.await.unwrap();
        let record = executor.pending_records().pop().unwrap();
        assert!(record.send_committed);
        assert!(record.absolute_deadline >= before_commit + policy.absolute_timeout());
        assert!(matches!(
            client
                .next_subscription_event(&cx, &live, &mut subscription)
                .await
                .unwrap(),
            Some(AsyncStdioSubscriptionEvent::Acknowledged { .. })
        ));
    });
}

#[test]
fn async_stdio_client_stalled_rejection_keeps_new_cancellation_queued() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut sibling = client
            .execute_core_with_timeout_policy(
                &cx,
                &live,
                "tools/list",
                serde_json::json!({}),
                RequestTimeoutPolicy::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap(),
            )
            .await
            .unwrap();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let executor = client.executor.clone();
        peer.0.lock().unwrap().hold_flush = true;
        let mut flushing =
            Box::pin(client.flush_controls(&cx, &live, Instant::now() + Duration::from_secs(5)));
        assert!(poll_once(flushing.as_mut()).await.is_pending());
        executor
            .poll_timeouts_at(&cx, Instant::now() + Duration::from_secs(3))
            .unwrap();
        peer.resume();
        flushing.await.unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), 4);
        assert!(
            matches!(&messages[2], JsonRpcMessage::Response(response) if response.id == Some(RequestId::Number(99)) && response.error.is_some())
        );
        assert!(
            matches!(&messages[3], JsonRpcMessage::Request(request) if request.method == "notifications/cancelled" && request.params.as_ref().unwrap()["requestId"] == 2)
        );
        assert!(!executor.has_external_controls(&cx).unwrap());
        assert_eq!(
            executor.terminal_records()[0].cancellation_transport_attempts,
            1
        );
        assert!(client.next_event(&cx, &live, &mut sibling).await.is_err());
    });
}

#[test]
fn async_stdio_client_partial_control_survives_dropped_wait_and_yields_selected_result() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut request =
            assert_send(client.execute_core(&cx, &live, "tools/list", serde_json::json!({})))
                .await
                .unwrap();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let before = peer.0.lock().unwrap().output.len();
        peer.0.lock().unwrap().write_budget = Some(7);
        let mut waiting = Box::pin(client.next_event(&cx, &live, &mut request));
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
        drop(waiting);
        assert!(!peer.0.lock().unwrap().write_dropped);
        peer.result(2, tools());
        let result = asupersync::time::timeout(
            cx.now(),
            Duration::from_millis(200),
            client.next_event(&cx, &live, &mut request),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(result, Some(AsyncStdioRequestEvent::Result(_))));
        assert_eq!(peer.0.lock().unwrap().output.len(), before + 7);
        assert!(!peer.0.lock().unwrap().write_dropped);
        peer.resume();
        peer.result(3, tools());
        client.list_tools(&cx, &live, None).await.unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), 4);
        assert!(
            matches!(&messages[2], JsonRpcMessage::Response(response) if response.id == Some(RequestId::Number(99)))
        );
        assert!(
            matches!(&messages[3], JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(3)))
        );
    });
}

#[test]
fn async_stdio_client_selected_timeout_is_not_hidden_by_partial_control() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut request = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let executor = client.executor.clone();
        let expires = executor.pending_records()[0].absolute_deadline;
        peer.0.lock().unwrap().write_budget = Some(7);
        let mut waiting = Box::pin(client.next_event(&cx, &live, &mut request));
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        executor.poll_timeouts_at(&cx, expires).unwrap();
        assert!(
            asupersync::time::timeout(cx.now(), Duration::from_millis(200), waiting)
                .await
                .unwrap()
                .is_err()
        );
        assert!(!peer.0.lock().unwrap().write_dropped);
        peer.resume();
        peer.result(3, tools());
        client.list_tools(&cx, &live, None).await.unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), 5);
        assert!(
            matches!(&messages[2], JsonRpcMessage::Response(response) if response.id == Some(RequestId::Number(99)))
        );
        assert!(
            matches!(&messages[3], JsonRpcMessage::Request(request) if request.method == "notifications/cancelled" && request.params.as_ref().unwrap()["requestId"] == 2)
        );
        assert!(
            matches!(&messages[4], JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(3)))
        );
    });
}

#[test]
fn async_stdio_client_stopped_unsent_control_attempt_does_not_cancel_new_waiter() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut request = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let before = peer.0.lock().unwrap().output.len();
        peer.0.lock().unwrap().write_budget = Some(0);
        let stopped = McpRequestCancellation::new();
        let mut waiting = Box::pin(client.next_event(&cx, &stopped, &mut request));
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        drop(waiting);
        stopped.cancel();
        peer.result(2, tools());
        peer.resume();
        assert!(matches!(
            client.next_event(&cx, &live, &mut request).await.unwrap(),
            Some(AsyncStdioRequestEvent::Result(_))
        ));
        assert!(!peer.0.lock().unwrap().write_dropped);
        let messages = peer.messages();
        assert_eq!(messages.len(), 3);
        assert!(peer.0.lock().unwrap().output.len() > before);
        assert!(
            matches!(&messages[2], JsonRpcMessage::Response(response) if response.id == Some(RequestId::Number(99)))
        );
    });
}

#[test]
fn async_stdio_client_stopped_control_isolated_from_next_publication() {
    run(|cx| async move {
        for budget in [Some(0), Some(7), None] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            let mut elected = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let mut retiring = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            peer.result(2, tools());
            client.drive_once(&cx, &live).await.unwrap();
            peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
            client.drive_once(&cx, &live).await.unwrap();
            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.write_budget = budget;
                wire.hold_flush = true;
                wire.output.len()
            };
            let stopped = McpRequestCancellation::new();
            let mut flushing = Box::pin(client.flush_controls(
                &cx,
                &stopped,
                Instant::now() + Duration::from_secs(5),
            ));
            assert!(poll_once(flushing.as_mut()).await.is_pending());
            drop(flushing);
            let written = peer.0.lock().unwrap().output.clone();
            if let Some(count) = budget {
                assert_eq!(written.len(), before + count);
            } else {
                assert!(written.len() > before);
                assert_eq!(written.last(), Some(&b'\n'));
            }

            // The selected rejection keeps its place even when cancellation
            // enters the other control queue before the next driver resumes.
            client.cancel(&cx, &mut retiring).unwrap();
            stopped.cancel();
            peer.resume();
            let next = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await;
            assert!(!live.is_cancel_requested());
            if budget == Some(0) {
                let mut next = next.unwrap();
                let messages = peer.messages();
                assert_eq!(messages.len(), 6);
                assert!(matches!(
                    &messages[3],
                    JsonRpcMessage::Response(reply)
                        if reply.id == Some(RequestId::Number(99)) && reply.error.is_some()
                ));
                assert!(matches!(
                    &messages[4],
                    JsonRpcMessage::Request(cancel)
                        if cancel.method == "notifications/cancelled"
                            && cancel.params.as_ref().unwrap()["requestId"] == 3
                ));
                assert_eq!(next.request_id(), &RequestId::Number(4));
                peer.result(4, tools());
                final_result(&cx, &mut client, &mut next).await;
                assert!(!client.is_closed());
            } else {
                assert_eq!(next.unwrap_err().code, McpErrorCode::InternalError);
                assert!(client.is_closed());
                let wire = peer.0.lock().unwrap();
                assert!(wire.read_dropped && wire.write_dropped);
                assert_eq!(wire.output, written);
            }
            assert!(matches!(
                final_result(&cx, &mut client, &mut elected).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert_eq!(
                client
                    .next_event(&cx, &live, &mut retiring)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );
        }
    });
}

#[test]
fn async_stdio_client_unsent_control_retry_keeps_first_deadline() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut request = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        client.cancel(&cx, &mut request).unwrap();
        peer.0.lock().unwrap().write_budget = Some(0);
        let before = peer.0.lock().unwrap().output.clone();
        let stopped = McpRequestCancellation::new();
        let first_deadline = Instant::now() + Duration::from_millis(200);
        let mut first = Box::pin(client.flush_controls(&cx, &stopped, first_deadline));
        assert!(poll_once(first.as_mut()).await.is_pending());
        drop(first);
        stopped.cancel();

        // No bytes escaped. A new driver may retry, but cannot buy the
        // stalled control another five seconds of connection ownership.
        let error = asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(2),
            client.flush_controls(&cx, &live, Instant::now() + Duration::from_secs(5)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(Instant::now() >= first_deadline);
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert_eq!(
            error.message,
            "Native client control publication deadline expired"
        );
        assert!(!live.is_cancel_requested());
        assert!(client.is_closed());
        let wire = peer.0.lock().unwrap();
        assert!(wire.read_dropped && wire.write_dropped);
        assert_eq!(wire.output, before);
    });
}

#[test]
fn async_stdio_client_control_expiry_beats_the_driving_admission_timer() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let before = peer.0.lock().unwrap().output.clone();
        let error = client
            .flush_controls(&cx, &live, Instant::now())
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert_eq!(
            error.message,
            "Native client control publication deadline expired"
        );
        assert!(!live.is_cancel_requested());
        assert!(client.is_closed());
        let wire = peer.0.lock().unwrap();
        assert!(wire.read_dropped && wire.write_dropped);
        assert_eq!(wire.output, before);
    });
}

#[test]
fn async_stdio_client_short_driver_can_leave_a_live_control_pending() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let before = peer.0.lock().unwrap().output.len();
        peer.0.lock().unwrap().write_budget = Some(7);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut first = Box::pin(client.flush_controls(&cx, &live, deadline));
        assert!(poll_once(first.as_mut()).await.is_pending());
        drop(first);
        let prefix = peer.0.lock().unwrap().output.clone();
        assert_eq!(prefix.len(), before + 7);
        peer.resume();

        // The current driver has no time left. It cannot write even though
        // the retained control is still live and the peer is now writable.
        let error = client
            .flush_controls(&cx, &live, Instant::now())
            .await
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert_eq!(peer.0.lock().unwrap().output, prefix);
        assert!(!client.is_closed());
        client.flush_controls(&cx, &live, deadline).await.unwrap();
        let messages = peer.messages();
        assert_eq!(messages.len(), 2);
        assert!(matches!(
            &messages[1],
            JsonRpcMessage::Response(reply)
                if reply.id == Some(RequestId::Number(99)) && reply.error.is_some()
        ));
        assert!(!client.executor.has_external_controls(&cx).unwrap());
    });
}

#[test]
fn async_stdio_client_stops_a_live_control_flush_on_detached_overflow() {
    run(|cx| async move {
        for queued in [1, crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS] {
            for budget in [Some(0), Some(7), None] {
                let (mut client, peer) = connect(&cx).await;
                let live = McpRequestCancellation::new();
                let request = client
                    .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                    .await
                    .unwrap();
                super::tests::queue_rejections(&cx, &client, queued);
                let (before, flushes) = {
                    let mut wire = peer.0.lock().unwrap();
                    wire.write_budget = budget;
                    wire.hold_flush = budget.is_none();
                    (wire.output.len(), wire.completed_flushes)
                };
                let mut flushing = Box::pin(client.flush_deferred_controls(&cx));
                // A short write yields once before it actually blocks.
                let prefix = poll_fn(|task| {
                    assert!(flushing.as_mut().poll(task).is_pending());
                    let wire = peer.0.lock().unwrap();
                    if wire.write_waker.is_some() {
                        Poll::Ready(wire.output.clone())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                if let Some(bytes) = budget {
                    assert_eq!(prefix.len(), before + bytes);
                } else {
                    assert!(prefix.len() > before && prefix.ends_with(b"\n"));
                }

                // Wake the same driver after retiring the detached owner.
                // There is no new client admission to catch the failure.
                drop(request);
                peer.resume();
                let result = flushing.await;
                assert!(!live.is_cancel_requested());
                assert!(!client.has_pending_protocol_work());
                if queued == 1 {
                    result.unwrap();
                    assert!(!client.is_closed());
                    peer.assert_handles_dropped(false);
                    assert_eq!(peer.0.lock().unwrap().completed_flushes, flushes + 2);
                    let messages = peer.messages();
                    assert_eq!(messages.len(), 4);
                    assert!(matches!(
                        &messages[2],
                        JsonRpcMessage::Response(reply)
                            if reply.id == Some(RequestId::Number(99))
                                && reply.error.as_ref().unwrap().code.as_i32() == Some(-32601)
                    ));
                    assert!(matches!(
                        &messages[3],
                        JsonRpcMessage::Request(notice)
                            if notice.method == "notifications/cancelled"
                                && notice.id.is_none()
                                && notice.params.as_ref().unwrap()["requestId"] == 2
                    ));
                } else {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InternalError);
                    assert_eq!(error.message, "Client cancellation control queue is full");
                    assert!(client.is_closed());
                    peer.assert_handles_dropped(true);
                    let wire = peer.0.lock().unwrap();
                    assert_eq!(wire.completed_flushes, flushes);
                    assert_eq!(wire.output, prefix);
                }
            }
        }
    });
}

#[test]
fn async_stdio_client_control_overflow_releases_suspended_writer() {
    run(|cx| async move {
        for mode in ["explicit", "token", "drop"] {
            let (mut client, peer) = connect(&cx).await;
            let original = McpRequestCancellation::new();
            let live = McpRequestCancellation::new();
            let mut request = client
                .execute_core(&cx, &original, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            super::tests::queue_rejections(
                &cx,
                &client,
                crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS,
            );
            let before = peer.0.lock().unwrap().output.len();
            peer.0.lock().unwrap().write_budget = Some(7);
            let mut waiting = Box::pin(client.next_event(&cx, &live, &mut request));
            assert!(poll_once(waiting.as_mut()).await.is_pending());
            drop(waiting);
            let prefix = peer.0.lock().unwrap().output.clone();
            assert_eq!(prefix.len(), before + 7);
            peer.assert_handles_dropped(false);
            assert!(!client.is_closed());

            // Retiring the active request overflows the shared control
            // queue before the suspended writer gets another poll.
            if mode == "drop" {
                drop(request);
                assert!(client.is_closed());
                let error = client.list_tools(&cx, &live, None).await.unwrap_err();
                assert_eq!(error.message, "Client cancellation control queue is full");
                peer.assert_handles_dropped(true);
                assert_eq!(peer.0.lock().unwrap().output, prefix);
                continue;
            }
            if mode == "explicit" {
                let error = client.cancel(&cx, &mut request).unwrap_err();
                assert_eq!(error.message, "Client cancellation control queue is full");
                peer.assert_handles_dropped(true);
            } else {
                original.cancel();
            }
            let error = client
                .next_event(&cx, &live, &mut request)
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            assert!(client.is_closed());
            peer.assert_handles_dropped(true);
            assert!(!live.is_cancel_requested());
            assert_eq!(peer.0.lock().unwrap().output, prefix);
        }
    });
}

#[test]
fn async_stdio_client_terminal_ingress_releases_retained_control() {
    run(|cx| async move {
        for (input, code) in [
            ("{malformed}\n", McpErrorCode::InternalError),
            (
                "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"invalid\"}}\n",
                McpErrorCode::InvalidRequest,
            ),
        ] {
            let (mut client, peer) = connect(&cx).await;
            let live = McpRequestCancellation::new();
            peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
            client.drive_once(&cx, &live).await.unwrap();
            let before = peer.0.lock().unwrap().output.len();
            peer.0.lock().unwrap().write_budget = Some(7);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut flushing = Box::pin(client.flush_controls(&cx, &live, deadline));
            assert!(poll_once(flushing.as_mut()).await.is_pending());
            let prefix = peer.0.lock().unwrap().output.clone();
            assert_eq!(prefix.len(), before + 7);
            peer.input(input);
            let error = flushing.await.unwrap_err();
            assert_eq!(error.code, code);
            let expected = if code == McpErrorCode::InvalidRequest {
                "Peer response omitted a request ID"
            } else {
                crate::TRANSPORT_CODEC_ERROR
            };
            assert_eq!(error.message, expected);
            assert_eq!(client.executor.terminal_error().unwrap().message, expected);
            assert!(client.is_closed());
            let wire = peer.0.lock().unwrap();
            assert!(wire.read_dropped && wire.write_dropped);
            assert_eq!(wire.output, prefix);
        }
    });
}

#[test]
fn async_stdio_client_retained_control_deadline_fails_connection_without_canceling_later_waiter() {
    run(|cx| async move {
        let (mut client, peer) = connect(&cx).await;
        let live = McpRequestCancellation::new();
        let mut request = client
            .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
            .await
            .unwrap();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\",\"params\":{}}\n");
        client.drive_once(&cx, &live).await.unwrap();
        let before = peer.0.lock().unwrap().output.len();
        peer.0.lock().unwrap().write_budget = Some(0);
        let mut flushing =
            Box::pin(client.flush_controls(&cx, &live, Instant::now() + Duration::from_millis(50)));
        assert!(poll_once(flushing.as_mut()).await.is_pending());
        drop(flushing);
        asupersync::time::sleep(cx.now(), Duration::from_millis(75)).await;
        // This new wait must observe the retained control's original deadline,
        // not start another 30-second bound or receive somebody else's cancel.
        let error = asupersync::time::timeout(
            cx.now(),
            Duration::from_millis(200),
            client.next_event(&cx, &live, &mut request),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert!(client.executor.pending_records().is_empty());
        assert!(client.take_cancellation_events().is_empty());
        assert_eq!(peer.0.lock().unwrap().output.len(), before);
        assert!(peer.0.lock().unwrap().write_dropped);
        assert!(peer.0.lock().unwrap().read_dropped);
        peer.resume();
        assert!(
            client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .is_err()
        );
        assert_eq!(peer.0.lock().unwrap().output.len(), before);
        assert!(!live.is_cancel_requested());
    });
}

#[cfg(feature = "tasks")]
#[test]
fn async_stdio_proxy_task_creation_and_get_exclude_unread_logs() {
    run(|cx| async move {
        let (mut client, peer) = connect_with(
            &cx,
            builder().with_tasks(),
            serde_json::json!({"extensions":{"io.modelcontextprotocol/tasks":{}}}),
        )
        .await;
        let live = McpRequestCancellation::new();
        let implementation = client.session.modern_client_implementation();
        let capabilities = ClientCapabilities {
            extensions: Some(BTreeMap::from([(
                TASKS_EXTENSION_NAME.to_owned(),
                serde_json::json!({}),
            )])),
            ..ClientCapabilities::default()
        };
        peer.input(&log_frame("before creation"));
        let mut owner = client
            .execute_task_core_for_proxy(
                &cx,
                &live,
                serde_json::json!({"name":"work", "arguments":{}}),
                &implementation,
                &capabilities,
            )
            .await
            .unwrap();
        let mut result = serde_json::json!({
            "resultType":"task", "taskId":"native-task", "status":"working",
            "createdAt":"2026-07-28T12:00:00Z", "lastUpdatedAt":"2026-07-28T12:00:00Z",
            "ttlMs":60_000,
        });
        peer.input(&log_frame("creating"));
        peer.result(2, result.clone());
        let mut observed = Vec::new();
        let event = client
            .next_event_with_server_notifications(&cx, &live, &mut owner, &mut |notice| {
                observed.push(notice.params.unwrap()["data"].clone());
            })
            .await
            .unwrap();
        assert!(matches!(
            event,
            Some(AsyncStdioRequestEvent::Result(result))
                if matches!(*result, CoreResult::Final(FinalCoreResult::ToolsCallTask { .. }))
        ));
        assert_eq!(observed, ["creating"]);

        peer.input(&log_frame("before get"));
        let mut on_log = |message: fastmcp_protocol::FinalLogMessageParams| {
            observed.push(message.data);
        };
        let id = crate::FinalTaskId::parse("native-task").unwrap();
        let mut read = Box::pin(client.get_task_final_with_metadata(
            &cx,
            &live,
            id.clone(),
            FinalRequestMeta::new(capabilities),
            &mut on_log,
        ));
        assert!(poll_once(read.as_mut()).await.is_pending());
        assert_eq!(peer.messages().len(), 3);
        peer.input(&log_frame("reading"));
        result["resultType"] = serde_json::json!("complete");
        peer.result(3, result);
        assert_eq!(read.await.unwrap().task.base().task_id, id);
        assert_eq!(observed, ["creating", "reading"]);
        let retained: Vec<_> = client
            .take_server_notifications()
            .into_iter()
            .map(|notice| notice.params.unwrap()["data"].clone())
            .collect();
        assert_eq!(retained, ["before creation", "before get"]);
    });
}

#[cfg(feature = "tasks")]
#[test]
fn async_stdio_task_log_observer_preserves_unrelated_and_undelivered_notifications() {
    run(|cx| async move {
        for invalid in [false, true] {
            let (mut client, peer) = connect_with(
                &cx,
                builder().with_tasks(),
                serde_json::json!({"extensions":{"io.modelcontextprotocol/tasks":{}}}),
            )
            .await;
            let live = McpRequestCancellation::new();
            let capabilities = ClientCapabilities {
                extensions: Some(BTreeMap::from([(
                    TASKS_EXTENSION_NAME.to_owned(),
                    serde_json::json!({}),
                )])),
                ..ClientCapabilities::default()
            };
            let id = crate::FinalTaskId::parse("native-task").unwrap();
            let mut observed = Vec::new();
            let mut on_log = |message: fastmcp_protocol::FinalLogMessageParams| {
                observed.push(message.data);
            };
            peer.0.lock().unwrap().hold_flush = true;
            let mut read = Box::pin(assert_send(client.get_task_final_with_metadata(
                &cx,
                &live,
                id.clone(),
                FinalRequestMeta::new(capabilities),
                &mut on_log,
            )));
            assert!(poll_once(read.as_mut()).await.is_pending());
            assert_eq!(peer.messages().len(), 2);
            peer.input(&log_frame("first"));
            peer.input(concat!(
                r#"{"jsonrpc":"2.0","method":"notifications/progress","#,
                r#""params":{"progressToken":"foreign","progress":1}}"#,
                "\n",
            ));
            if invalid {
                peer.input(concat!(
                    r#"{"jsonrpc":"2.0","method":"notifications/message","#,
                    r#""params":{"level":false,"data":"middle"}}"#,
                    "\n",
                ));
            } else {
                peer.input(&log_frame("middle"));
            }
            peer.input(&log_frame("last"));
            peer.result(
                2,
                serde_json::json!({
                    "resultType":"complete","taskId":"native-task","status":"working",
                    "createdAt":"2026-07-28T12:00:00Z","lastUpdatedAt":"2026-07-28T12:00:00Z",
                    "ttlMs":60_000,
                }),
            );
            assert!(poll_once(read.as_mut()).await.is_pending());
            assert!(peer.0.lock().unwrap().input.is_empty());
            peer.resume();
            let result = read.await;
            let retained = client.take_server_notifications();
            assert_eq!(retained.len(), 1 + usize::from(invalid));
            assert_eq!(retained[0].method, "notifications/progress");
            assert_eq!(
                retained[0].params.as_ref().unwrap()["progressToken"],
                "foreign"
            );
            if invalid {
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert_eq!(
                    error.message,
                    "Memory Tasks received an invalid log notification"
                );
                assert_eq!(observed, ["first"]);
                assert_eq!(retained[1].params.as_ref().unwrap()["data"], "last");
            } else {
                assert_eq!(result.unwrap().task.base().task_id, id);
                assert_eq!(observed, ["first", "middle", "last"]);
            }
            assert!(client.take_server_notifications().is_empty());
            assert!(!client.is_closed());
        }
    });
}

#[cfg(feature = "tasks")]
#[test]
fn async_stdio_client_task_update_rechecks_retention_before_each_native_write() {
    run(|cx| async move {
        for partial in [false, true] {
            let (mut client, peer) = connect_with(
                &cx,
                builder().with_tasks(),
                serde_json::json!({
                    "extensions":{"io.modelcontextprotocol/tasks":{}}
                }),
            )
            .await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let expires = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap()
                + 150;
            // Epoch creation plus a finite TTL gives this snapshot a precise
            // near-future expiry without rounding a formatted wall timestamp.
            let task: crate::FinalTask = serde_json::from_value(serde_json::json!({
                "taskId":"expiring-native-input", "status":"input_required",
                "createdAt":"1970-01-01T00:00:00Z", "lastUpdatedAt":"1970-01-01T00:00:00Z",
                "ttlMs":expires, "inputRequests":{"roots":{"method":"roots/list"}}
            }))
            .unwrap();
            let responses =
                serde_json::from_value(serde_json::json!({"roots":{"roots":[]}})).unwrap();
            let before = peer.0.lock().unwrap().output.len();
            peer.0.lock().unwrap().write_budget = Some(if partial { 7 } else { 0 });
            let mut update = Box::pin(client.update_task_final(&cx, &live, &task, responses));
            assert!(poll_once(update.as_mut()).await.is_pending());
            asupersync::time::sleep(cx.now(), Duration::from_millis(200)).await;
            peer.resume();
            assert_eq!(update.await.unwrap_err().code, McpErrorCode::InvalidRequest);
            assert_eq!(
                peer.0.lock().unwrap().output.len(),
                before + if partial { 7 } else { 0 }
            );
            if partial {
                assert!(peer.0.lock().unwrap().write_dropped);
                assert!(client.next_event(&cx, &live, &mut sibling).await.is_err());
            } else {
                assert!(!peer.0.lock().unwrap().write_dropped);
                peer.result(2, tools());
                final_result(&cx, &mut client, &mut sibling).await;
                peer.result(3, tools());
                client.list_tools(&cx, &live, None).await.unwrap();
                assert_eq!(peer.messages().len(), 3);
            }
        }
    });
}

#[cfg(feature = "tasks")]
#[test]
fn async_stdio_client_tasks_creation_and_poll_use_the_shared_typed_lifecycle() {
    run(|cx| async move {
        let (mut client, peer) = connect_with(
            &cx,
            builder().with_tasks(),
            serde_json::json!({
                "extensions":{"io.modelcontextprotocol/tasks":{}}
            }),
        )
        .await;
        assert!(client.tasks_active());
        let live = McpRequestCancellation::new();
        peer.result(2, serde_json::json!({
            "resultType":"task", "taskId":"native-task", "status":"working",
            "createdAt":"2026-07-28T12:00:00Z", "lastUpdatedAt":"2026-07-28T12:00:00Z", "ttlMs":60000
        }));
        let outcome = client
            .call_tool_final_outcome(&cx, &live, "work", serde_json::json!({}))
            .await
            .unwrap();
        let crate::FinalToolCallOutcome::Task(task) = outcome else {
            panic!("expected a durable task");
        };
        peer.result(3, serde_json::json!({
            "resultType":"complete", "taskId":"native-task", "status":"working",
            "createdAt":"2026-07-28T12:00:00Z", "lastUpdatedAt":"2026-07-28T12:00:00Z", "ttlMs":60000
        }));
        client
            .get_task_final(&cx, &live, task.task.base().task_id.clone())
            .await
            .unwrap();
        assert!(
            matches!(&peer.messages()[2], JsonRpcMessage::Request(request) if request.method == "tasks/get")
        );
    });
}
