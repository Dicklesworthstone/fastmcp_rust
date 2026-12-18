//! Actual NDJSON publication, abandonment, and response custody without a worker.

use super::*;
use crate::{
    FinalTaskSubmission, FinalTaskSubmissionError, FinalTaskSubmissionEvent,
    FinalTaskSubmissionState, FinalToolCallOutcome,
};

async fn tasks_client(cx: &Cx) -> (AsyncStdioClient, Peer) {
    connect_with(
        cx,
        builder().with_tasks(),
        serde_json::json!({"extensions":{"io.modelcontextprotocol/tasks":{}}}),
    )
    .await
}

async fn outcome(
    cx: &Cx,
    client: &mut AsyncStdioClient,
    submission: &mut FinalTaskSubmission,
) -> FinalToolCallOutcome {
    loop {
        match assert_send(submission.next_event(client, cx))
            .await
            .unwrap()
            .expect("native submission must return its exact outcome")
        {
            FinalTaskSubmissionEvent::Result(result) => return *result,
            FinalTaskSubmissionEvent::Notification(_) => {}
        }
    }
}

#[test]
fn async_stdio_task_submission_drop_and_cancel_observe_zero_partial_and_flushed_bytes() {
    run(|cx| async move {
        for stage in ["zero", "partial", "flush"] {
            for cancel in [false, true] {
                let (mut client, peer) = tasks_client(&cx).await;
                let live = McpRequestCancellation::new();
                let mut sibling = client
                    .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                    .await
                    .unwrap();
                let before = peer.0.lock().unwrap().output.len();
                {
                    let mut wire = peer.0.lock().unwrap();
                    wire.write_budget = match stage {
                        "zero" => Some(0),
                        "partial" => Some(7),
                        _ => None,
                    };
                    wire.hold_flush = stage == "flush";
                }
                let token = McpRequestCancellation::new();
                let mut submission = client
                    .prepare_task_submission("work", serde_json::json!({"key":"app-key"}))
                    .unwrap();
                let mut sending = Box::pin(assert_send(submission.send(&mut client, &cx, &token)));
                assert!(poll_once(sending.as_mut()).await.is_pending());
                if cancel {
                    token.cancel();
                    let error = sending.as_mut().await.unwrap_err();
                    assert_eq!(
                        matches!(error, FinalTaskSubmissionError::NotDispatched(_)),
                        stage == "zero"
                    );
                }
                // Dropping the send must preserve any progress recorded
                // before the writer yielded or stalled on flush.
                drop(sending);
                assert_eq!(
                    submission.state(),
                    if stage == "zero" {
                        FinalTaskSubmissionState::NotDispatched
                    } else {
                        FinalTaskSubmissionState::DeliveryUnknown
                    }
                );
                assert!(submission.request_id().is_none());
                let after = peer.0.lock().unwrap().output.len();
                match stage {
                    "zero" => assert_eq!(after, before),
                    "partial" => assert_eq!(after, before + 7),
                    _ => assert!(after > before + 7),
                }
                assert_eq!(peer.0.lock().unwrap().write_dropped, stage != "zero");
                peer.assert_handles_dropped(stage != "zero");
                assert!(submission.send(&mut client, &cx, &live).await.is_err());
                assert_eq!(
                    peer.0.lock().unwrap().output.len(),
                    after,
                    "the consumed attempt cannot replay"
                );
                if stage == "zero" {
                    peer.resume();
                    peer.result(2, tools());
                    final_result(&cx, &mut client, &mut sibling).await;
                    peer.result(3, tools());
                    client.list_tools(&cx, &live, None).await.unwrap();
                    assert_eq!(peer.messages().len(), 3);
                } else {
                    assert!(client.next_event(&cx, &live, &mut sibling).await.is_err());
                    // Framing loss closes this connection, never the caller or
                    // an unrelated connection on its application runtime.
                    let (mut healthy, healthy_peer) = connect(&cx).await;
                    healthy_peer.result(2, tools());
                    healthy.list_tools(&cx, &live, None).await.unwrap();
                }
                assert!(cx.checkpoint().is_ok());
            }
        }
    });
}

fn assert_failed_submission(
    submission: &FinalTaskSubmission,
    error: &FinalTaskSubmissionError,
    expected: FinalTaskSubmissionState,
) {
    assert_eq!(submission.state(), expected);
    assert!(submission.request_id().is_none());
    assert!(matches!(
        (expected, error),
        (
            FinalTaskSubmissionState::NotDispatched,
            FinalTaskSubmissionError::NotDispatched(_)
        ) | (
            FinalTaskSubmissionState::DeliveryUnknown,
            FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_)
        )
    ));
}

#[test]
fn async_stdio_task_submission_ingress_failure_tracks_only_its_own_bytes() {
    run(|cx| async move {
        use FinalTaskSubmissionState::{DeliveryUnknown, NotDispatched};
        for (budget, expected) in [
            (Some(0), NotDispatched),
            (Some(1), DeliveryUnknown),
            (Some(7), DeliveryUnknown),
            (None, DeliveryUnknown),
        ] {
            let (mut client, peer) = tasks_client(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.write_budget = budget;
                wire.hold_flush = true;
                wire.output.clone()
            };
            let mut submission = client
                .prepare_task_submission("work", serde_json::json!({}))
                .unwrap();
            let mut sending = Box::pin(assert_send(submission.send(&mut client, &cx, &live)));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            let stalled = peer.0.lock().unwrap().output.clone();
            assert!(stalled.starts_with(&before));
            match budget {
                Some(count) => assert_eq!(stalled.len(), before.len() + count),
                None => {
                    assert_eq!(stalled.last(), Some(&b'\n'));
                    assert_eq!(peer.messages().len(), 3);
                }
            }

            // The identical read error closes both halves in every case.
            peer.input("{malformed}\n");
            let error = sending.await.unwrap_err();
            assert_eq!(error.cause().unwrap().message, crate::TRANSPORT_CODEC_ERROR);
            assert_failed_submission(&submission, &error, expected);
            assert!(client.is_closed());
            peer.assert_handles_dropped(true);
            assert!(client.executor.pending_records().is_empty());
            assert!(client.next_event(&cx, &live, &mut sibling).await.is_err());
            assert!(submission.send(&mut client, &cx, &live).await.is_err());
            assert_eq!(peer.0.lock().unwrap().output, stalled);
        }
    });
}

#[test]
fn async_stdio_task_submission_distinguishes_zero_writes_from_invalid_counts() {
    run(|cx| async move {
        use FinalTaskSubmissionState::{DeliveryUnknown, NotDispatched};
        for (report, detail, expected) in [
            (Ok(0), "write returned zero", NotDispatched),
            (
                Err(std::io::ErrorKind::Interrupted.into()),
                "write returned zero",
                NotDispatched,
            ),
            (
                Ok(usize::MAX),
                "overreported accepted bytes",
                DeliveryUnknown,
            ),
            (
                Err(std::io::Error::other("writer failed")),
                "writer failed",
                DeliveryUnknown,
            ),
        ] {
            let (mut client, peer) = tasks_client(&cx).await;
            let live = McpRequestCancellation::new();
            let interrupted = matches!(
                &report,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted
            );
            let before = {
                let mut wire = peer.0.lock().unwrap();
                wire.next_write_failure = Some(report);
                // Only Interrupted permits another poll. Return a definite
                // zero then, so a premature publication mark is observable.
                wire.next_write_limit = Some(0);
                wire.output.clone()
            };
            let mut submission = client
                .prepare_task_submission("work", serde_json::json!({}))
                .unwrap();
            let error = submission.send(&mut client, &cx, &live).await.unwrap_err();
            assert!(error.cause().unwrap().message.contains(detail));
            assert_failed_submission(&submission, &error, expected);
            assert!(client.is_closed());
            assert!(submission.send(&mut client, &cx, &live).await.is_err());
            let wire = peer.0.lock().unwrap();
            assert!(wire.next_write_failure.is_none());
            assert_eq!(wire.next_write_limit.is_none(), interrupted);
            assert!(wire.read_dropped && wire.write_dropped);
            assert_eq!(wire.output, before);
        }
    });
}

fn early_task_reply(peer: &Peer, wire_id: &str) {
    const RESULT: &str = concat!(
        r#"{"resultType":"task","taskId":"early-task","status":"working","#,
        r#""createdAt":"2026-07-28T12:00:00Z","lastUpdatedAt":"2026-07-28T12:00:00Z","#,
        r#""ttlMs":null,"vendor":{"exact":7.30e-2}}"#,
    );
    peer.input(&format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{wire_id},\"result\":{RESULT}}}\n"
    ));
}

fn assert_early_task(outcome: FinalToolCallOutcome) {
    assert!(
        matches!(
            outcome,
            FinalToolCallOutcome::Task(receipt)
                if receipt.task.base().task_id.as_str() == "early-task"
                    && serde_json::to_string(&receipt)
                        .is_ok_and(|source| source.contains("7.30e-2"))
        ),
        "the interrupted operation must retain the exact Task ID and numeric extras"
    );
}

#[test]
fn async_stdio_task_receipt_survives_yield_while_draining_buffered_progress() {
    run(|cx| async move {
        let (mut client, peer) = tasks_client(&cx).await;
        let origin = McpRequestCancellation::new();
        let implementation = client.session.modern_client_implementation();
        let capabilities = client.session.client_capabilities().clone();
        let mut owner = client
            .execute_task_core_for_proxy(
                &cx,
                &origin,
                serde_json::json!({
                    "name":"work","arguments":{},"_meta":{"progressToken":"buffered"}
                }),
                &implementation,
                &capabilities,
            )
            .await
            .unwrap();
        buffer_progress(&cx, &mut client, &peer, || early_task_reply(&peer, "2")).await;
        let waiter = McpRequestCancellation::new();
        let mut drain = Box::pin(read_buffered_progress(&cx, &mut client, &waiter, &mut owner));
        assert!(poll_once(drain.as_mut()).await.is_pending());
        waiter.cancel();
        drain.await.unwrap();
        let result = client.next_event(&cx, &waiter, &mut owner).await.unwrap();
        let Some(AsyncStdioRequestEvent::Result(result)) = result else {
            panic!("missing buffered task receipt");
        };
        let CoreResult::Final(FinalCoreResult::ToolsCallTask { result }) = *result else {
            panic!("expected the admitted task result");
        };
        assert_early_task(FinalToolCallOutcome::Task(result));
        let again = client.next_event(&cx, &origin, &mut owner).await.unwrap();
        assert!(again.is_none());
        client.flush_deferred_controls(&cx).await.unwrap();
        assert_eq!(peer.messages().len(), 3);
        assert!(!client.is_closed());
    });
}

#[test]
fn async_stdio_tasks_mrtr_cancellation_only_recovers_a_matched_task() {
    run(|cx| async move {
        for reply in [
            "task", "wrong-id", "missing", "invalid", "complete", "input",
        ] {
            let (mut client, peer) = tasks_client(&cx).await;
            let executor = client.executor.clone();
            let token = McpRequestCancellation::new();
            let mut callbacks = 0;
            peer.0.lock().unwrap().hold_flush = true;
            let mut call = Box::pin(client.call_tool_final_outcome_with_mrtr_retry(
                &cx,
                &token,
                Instant::now() + Duration::from_secs(3),
                "work",
                serde_json::json!({}),
                |_| {
                    callbacks += 1;
                    Ok(crate::MrtrInputResponses::new())
                },
            ));
            assert!(poll_once(call.as_mut()).await.is_pending());
            let sent = peer.0.lock().unwrap().output.clone();
            assert_eq!(peer.messages().len(), 2);
            match reply {
                "task" => early_task_reply(&peer, "2.00"),
                "wrong-id" => early_task_reply(&peer, r#""2""#),
                "missing" => {}
                "invalid" => peer.result(
                    2,
                    serde_json::json!({"resultType":"task","taskId":"incomplete"}),
                ),
                "complete" => {
                    peer.result(2, serde_json::json!({"resultType":"complete","content":[]}));
                }
                _ => peer.result(
                    2,
                    serde_json::json!({"resultType":"input_required","requestState":"waiting"}),
                ),
            }
            assert!(poll_once(call.as_mut()).await.is_pending());
            let matched = !matches!(reply, "wrong-id" | "missing");
            assert_eq!(executor.pending_records().is_empty(), matched);
            if matched {
                assert_eq!(
                    executor.terminal_records()[0].terminal_reason,
                    crate::ExecutionTerminalReason::FinalResponse
                );
            }
            token.cancel();
            let result = call.await;
            if reply == "task" {
                assert_early_task(result.unwrap());
            } else {
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
            }
            assert_eq!(callbacks, 0);
            assert!(client.is_closed());
            assert!(executor.pending_records().is_empty());
            assert!(executor.terminal_records().is_empty());
            assert_eq!(peer.0.lock().unwrap().output, sent);
        }
    });
}

#[test]
fn async_stdio_tasks_mrtr_deadline_keeps_a_receipt_from_the_continuation() {
    run(|cx| async move {
        for task in [false, true] {
            let (mut client, peer) = tasks_client(&cx).await;
            let executor = client.executor.clone();
            let live = McpRequestCancellation::new();
            let deadline = Instant::now() + Duration::from_millis(500);
            let mut callbacks = 0;
            let mut call = Box::pin(client.call_tool_final_outcome_with_async_mrtr_retry(
                &cx,
                &live,
                deadline,
                "work",
                serde_json::json!({}),
                |_, _| {
                    callbacks += 1;
                    Box::pin(async { Ok(crate::MrtrInputResponses::new()) })
                },
            ));
            assert!(poll_once(call.as_mut()).await.is_pending());
            peer.0.lock().unwrap().hold_flush = true;
            peer.result(
                2,
                serde_json::json!({"resultType":"input_required","requestState":"step-two"}),
            );
            assert!(poll_once(call.as_mut()).await.is_pending());
            assert!(matches!(
                peer.messages().as_slice(),
                [_, _, JsonRpcMessage::Request(retry)]
                    if retry.method == "tools/call"
                        && retry.id == Some(RequestId::Number(3))
                        && retry.params.as_ref().is_some_and(|p| p["requestState"] == "step-two")
            ));
            let sent = peer.0.lock().unwrap().output.clone();
            if task {
                early_task_reply(&peer, "3");
            } else {
                peer.result(3, serde_json::json!({"resultType":"complete","content":[]}));
            }
            assert!(poll_once(call.as_mut()).await.is_pending());
            assert!(executor.pending_records().is_empty());
            // Leave flush stalled until the outer MRTR timer ends the wait.
            let result = call.await;
            assert!(Instant::now() >= deadline);
            if task {
                assert_early_task(result.unwrap());
            } else {
                assert_eq!(
                    result.unwrap_err().data.unwrap()["timeoutSource"],
                    "absolute"
                );
            }
            assert_eq!(callbacks, 1);
            assert!(client.is_closed());
            assert!(executor.terminal_records().is_empty());
            assert_eq!(peer.0.lock().unwrap().output, sent);
        }
    });
}

#[test]
fn async_stdio_tasks_mrtr_installed_handler_retains_a_task_without_late_effects() {
    run(|cx| async move {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for task in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&calls);
            let handlers =
                crate::ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
                    observed.fetch_add(1, Ordering::Relaxed);
                    Box::pin(async {
                        Ok(crate::FinalEmbeddedRootsListResult { roots: Vec::new() })
                    })
                });
            let (mut client, peer) = connect_with(
                &cx,
                builder().with_tasks().reverse_request_handlers(handlers),
                serde_json::json!({"extensions":{"io.modelcontextprotocol/tasks":{}}}),
            )
            .await;
            let executor = client.executor.clone();
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            let token = McpRequestCancellation::new();
            let mut call = Box::pin(client.call_tool_final_outcome_with_handlers(
                &cx,
                &token,
                "work",
                serde_json::json!({}),
            ));
            assert!(poll_once(call.as_mut()).await.is_pending());
            let challenge = serde_json::json!({
                "resultType":"input_required","requestState":"wait",
                "inputRequests":{"roots":{"method":"roots/list"}}
            });
            peer.0.lock().unwrap().hold_flush = true;
            peer.result(3, challenge.clone());
            assert!(poll_once(call.as_mut()).await.is_pending());
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            let sent = peer.0.lock().unwrap().output.clone();
            assert_eq!(peer.messages().len(), 4);
            peer.result(2, tools());
            assert!(poll_once(call.as_mut()).await.is_pending());
            if task {
                early_task_reply(&peer, "4");
            } else {
                peer.result(4, challenge);
            }
            assert!(poll_once(call.as_mut()).await.is_pending());
            assert!(executor.pending_records().is_empty());
            token.cancel();
            let result = call.await;
            if task {
                assert_early_task(result.unwrap());
            } else {
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
            }
            assert!(client.is_closed());
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert!(matches!(
                client.next_event(&cx, &live, &mut sibling).await.unwrap(),
                Some(MemoryRequestEvent::Result(_))
            ));
            assert!(executor.terminal_records().is_empty());
            assert_eq!(peer.0.lock().unwrap().output, sent);
        }
    });
}

#[test]
fn async_stdio_task_submission_cannot_adopt_a_receipt_started_before_publication() {
    run(|cx| async move {
        use FinalTaskSubmissionState::{AwaitingResponse, DeliveryUnknown, Resolved};
        for fresh in [false, true] {
            let (mut client, peer) = tasks_client(&cx).await;
            let live = McpRequestCancellation::new();
            let mut first = client
                .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                .await
                .unwrap();
            peer.result(2, tools());
            peer.input(concat!(
                r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"task","taskId":"stale","#,
                r#""status":"working","createdAt":"2026-07-28T12:00:00Z","#,
                r#""lastUpdatedAt":"2026-07-28T12:00:00Z","ttlMs":null}}"#,
            ));
            final_result(&cx, &mut client, &mut first).await;
            assert!(peer.0.lock().unwrap().input.is_empty());

            let executor = client.executor.clone();
            let mut submission = client
                .prepare_task_submission("work", serde_json::json!({}))
                .unwrap();
            peer.0.lock().unwrap().hold_flush = true;
            let mut sending = Box::pin(assert_send(submission.send(&mut client, &cx, &live)));
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert_eq!(peer.messages().len(), 3);
            peer.input("\r\n");
            assert!(poll_once(sending.as_mut()).await.is_pending());
            assert_eq!(executor.pending_records().len(), 1);
            let replies = executor.take_uncorrelated_responses();
            assert_eq!(replies.len(), 1);
            assert_eq!(replies[0].result.as_ref().unwrap()["taskId"], "stale");
            if fresh {
                early_task_reply(&peer, "3.00");
                assert!(poll_once(sending.as_mut()).await.is_pending());
                assert!(executor.pending_records().is_empty());
            }
            drop(sending);
            assert!(client.is_closed());
            if fresh {
                assert_eq!(submission.state(), AwaitingResponse);
                assert_early_task(outcome(&cx, &mut client, &mut submission).await);
                assert_eq!(submission.state(), Resolved);
            } else {
                assert_eq!(submission.state(), DeliveryUnknown);
                let error = submission.next_event(&mut client, &cx).await.unwrap_err();
                assert_failed_submission(&submission, &error, DeliveryUnknown);
            }
            assert_eq!(peer.messages().len(), 3);
        }
    });
}

#[test]
fn async_stdio_task_submission_retains_elected_reply_when_flush_is_interrupted() {
    run(|cx| async move {
        use FinalTaskSubmissionState::{AwaitingResponse, DeliveryUnknown, Resolved};
        for stop in ["drop", "cancel", "ingress"] {
            // The numeric alias owns this request. The same digits in a
            // string do not, even when the rest of the frame is identical.
            for (wire_id, matched) in [("3.00", true), (r#""3""#, false)] {
                let (mut client, peer) = tasks_client(&cx).await;
                let live = McpRequestCancellation::new();
                let mut sibling = client
                    .execute_core(&cx, &live, "tools/list", serde_json::json!({}))
                    .await
                    .unwrap();
                let executor = client.executor.clone();
                let token = McpRequestCancellation::new();
                let mut submission = client
                    .prepare_task_submission("work", serde_json::json!({}))
                    .unwrap();
                peer.0.lock().unwrap().hold_flush = true;
                let mut sending = Box::pin(assert_send(submission.send(&mut client, &cx, &token)));
                assert!(poll_once(sending.as_mut()).await.is_pending());
                let sent = peer.0.lock().unwrap().output.clone();
                assert_eq!(sent.last(), Some(&b'\n'));
                assert_eq!(peer.messages().len(), 3);
                early_task_reply(&peer, wire_id);
                assert!(poll_once(sending.as_mut()).await.is_pending());
                let pending = executor.pending_records();
                assert_eq!(pending.len(), if matched { 1 } else { 2 });
                if matched {
                    assert_eq!(pending[0].request_id, *sibling.request_id());
                }
                if stop != "drop" {
                    if stop == "cancel" {
                        token.cancel();
                    } else {
                        peer.input("{malformed}\n");
                    }
                    let result = sending.as_mut().await;
                    if matched {
                        result.unwrap();
                    } else {
                        assert!(matches!(
                            result,
                            Err(FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_))
                        ));
                    }
                }
                drop(sending);
                assert!(client.is_closed());
                peer.assert_handles_dropped(true);
                assert!(executor.pending_records().is_empty());
                assert!(client.next_event(&cx, &live, &mut sibling).await.is_err());
                let retry = submission.send(&mut client, &cx, &live).await.unwrap_err();
                if matched {
                    assert!(matches!(retry, FinalTaskSubmissionError::InvalidState));
                    assert_eq!(submission.state(), AwaitingResponse);
                    assert_eq!(submission.request_id(), Some(&RequestId::Number(3)));
                    let FinalToolCallOutcome::Task(receipt) =
                        outcome(&cx, &mut client, &mut submission).await
                    else {
                        panic!("the matching Task response must survive the interrupted flush");
                    };
                    assert_eq!(receipt.task.base().task_id.as_str(), "early-task");
                    assert!(serde_json::to_string(&receipt).unwrap().contains("7.30e-2"));
                    assert_eq!(submission.state(), Resolved);
                    assert!(
                        submission
                            .next_event(&mut client, &cx)
                            .await
                            .unwrap()
                            .is_none()
                    );
                } else {
                    assert_failed_submission(&submission, &retry, DeliveryUnknown);
                    let error = submission.next_event(&mut client, &cx).await.unwrap_err();
                    assert_failed_submission(&submission, &error, DeliveryUnknown);
                }
                assert!(executor.terminal_records().is_empty());
                assert_eq!(peer.0.lock().unwrap().output, sent);
            }
        }
    });
}

#[test]
fn async_stdio_task_submission_retained_reply_still_requires_a_valid_task() {
    run(|cx| async move {
        let (mut client, peer) = tasks_client(&cx).await;
        let token = McpRequestCancellation::new();
        let mut submission = client
            .prepare_task_submission("work", serde_json::json!({}))
            .unwrap();
        peer.0.lock().unwrap().hold_flush = true;
        let mut sending = Box::pin(submission.send(&mut client, &cx, &token));
        assert!(poll_once(sending.as_mut()).await.is_pending());
        peer.result(
            2,
            serde_json::json!({"resultType":"task", "taskId":"incomplete"}),
        );
        assert!(poll_once(sending.as_mut()).await.is_pending());
        token.cancel();
        sending.await.unwrap();
        assert_eq!(
            submission.state(),
            FinalTaskSubmissionState::AwaitingResponse
        );
        let error = submission.next_event(&mut client, &cx).await.unwrap_err();
        let FinalTaskSubmissionError::TaskCreationDeliveryUnknown(cause) = error else {
            panic!("invalid Task delivery must stay uncertain");
        };
        assert_eq!(cause.code, McpErrorCode::InvalidRequest);
        assert_eq!(
            submission.state(),
            FinalTaskSubmissionState::DeliveryUnknown
        );
        assert!(client.is_closed());
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_task_call_preserves_early_receipt_on_flush_failure() {
    run(|cx| async move {
        for task in [false, true] {
            let (mut client, peer) = tasks_client(&cx).await;
            let live = McpRequestCancellation::new();
            peer.0.lock().unwrap().hold_flush = true;
            let mut call =
                Box::pin(client.call_tool_final_outcome(&cx, &live, "work", serde_json::json!({})));
            assert!(poll_once(call.as_mut()).await.is_pending());
            if task {
                early_task_reply(&peer, "2");
            } else {
                peer.result(2, serde_json::json!({"resultType":"complete","content":[]}));
            }
            assert!(poll_once(call.as_mut()).await.is_pending());
            peer.input("{malformed}\n");
            match call.await.unwrap() {
                FinalToolCallOutcome::Task(receipt) if task => {
                    assert_eq!(receipt.task.base().task_id.as_str(), "early-task");
                }
                FinalToolCallOutcome::Complete(result) if !task => {
                    assert!(result.payload.content.is_empty());
                }
                _ => panic!("the direct call must return the original result family"),
            }
            assert!(client.is_closed());
            assert_eq!(peer.messages().len(), 2);
        }
    });
}

#[test]
fn async_stdio_ordinary_call_does_not_hide_flush_failure() {
    run(|cx| async move {
        let (mut client, peer) = tasks_client(&cx).await;
        let live = McpRequestCancellation::new();
        let executor = client.executor.clone();
        peer.0.lock().unwrap().hold_flush = true;
        let mut call = Box::pin(client.execute_core(
            &cx,
            &live,
            "tools/call",
            serde_json::json!({"name":"work","arguments":{}}),
        ));
        assert!(poll_once(call.as_mut()).await.is_pending());
        peer.result(2, serde_json::json!({"resultType":"complete","content":[]}));
        assert!(poll_once(call.as_mut()).await.is_pending());
        assert!(executor.pending_records().is_empty());
        assert_eq!(
            executor.terminal_records()[0].terminal_reason,
            crate::ExecutionTerminalReason::FinalResponse
        );
        peer.input("{malformed}\n");
        assert_eq!(
            call.await.unwrap_err().message,
            crate::TRANSPORT_CODEC_ERROR
        );
        assert!(client.is_closed());
        assert!(executor.terminal_records().is_empty());
        assert_eq!(peer.messages().len(), 2);
    });
}

#[test]
fn async_stdio_task_submission_dropped_partial_result_read_resumes_without_resending() {
    run(|cx| async move {
        let (mut client, peer) = tasks_client(&cx).await;
        let live = McpRequestCancellation::new();
        let mut submission = client
            .prepare_task_submission("work", serde_json::json!({}))
            .unwrap();
        assert_send(submission.send(&mut client, &cx, &live))
            .await
            .unwrap();
        peer.input("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resultType\":\"task\",");
        let mut reading = Box::pin(submission.next_event(&mut client, &cx));
        assert!(poll_once(reading.as_mut()).await.is_pending());
        drop(reading);
        assert_eq!(
            submission.state(),
            FinalTaskSubmissionState::AwaitingResponse
        );
        peer.input("\"taskId\":\"native-owned-task\",\"status\":\"working\",\"createdAt\":\"2026-07-28T12:00:00Z\",\"lastUpdatedAt\":\"2026-07-28T12:00:00Z\",\"ttlMs\":null,\"vendor\":{\"exact\":7.30e-2}}}\n");
        let FinalToolCallOutcome::Task(receipt) = outcome(&cx, &mut client, &mut submission).await
        else {
            panic!("the original Task receipt must survive read abandonment");
        };
        assert_eq!(receipt.task.base().task_id.as_str(), "native-owned-task");
        assert!(serde_json::to_string(&receipt).unwrap().contains("7.30e-2"));
        assert_eq!(submission.state(), FinalTaskSubmissionState::Resolved);
        assert!(
            submission
                .next_event(&mut client, &cx)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(peer.messages().len(), 2);
        let handle = crate::FinalTaskHandle::from_created(&receipt).unwrap();
        assert_eq!(handle.task().base().task_id.as_str(), "native-owned-task");
        peer.result(3, tools());
        client.list_tools(&cx, &live, None).await.unwrap();
    });
}

#[test]
fn async_stdio_task_submission_lost_result_is_typed_unknown_and_does_not_cancel_a_task() {
    run(|cx| async move {
        for stop in ["cancel", "timeout", "close", "malformed"] {
            let (mut client, peer) = tasks_client(&cx).await;
            let token = McpRequestCancellation::new();
            let mut submission = client
                .prepare_task_submission_with_timeout_policy(
                    "work",
                    serde_json::json!({"application_idempotency_key":"known-only-to-app"}),
                    RequestTimeoutPolicy::new(Duration::from_secs(1), Duration::from_secs(2))
                        .unwrap(),
                )
                .unwrap();
            submission.send(&mut client, &cx, &token).await.unwrap();
            assert!(
                matches!(&peer.messages()[1], JsonRpcMessage::Request(request) if request.method == "tools/call")
            );
            match stop {
                "cancel" => {
                    token.cancel();
                }
                "timeout" => {
                    client
                        .executor
                        .poll_timeouts_at(&cx, Instant::now() + Duration::from_secs(3))
                        .unwrap();
                }
                "close" => {
                    submission.close();
                }
                _ => {
                    peer.result(
                        2,
                        serde_json::json!({"resultType":"task", "taskId":"incomplete"}),
                    );
                }
            }
            let error = submission.next_event(&mut client, &cx).await.unwrap_err();
            assert!(matches!(
                error,
                FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_)
            ));
            assert_eq!(
                submission.state(),
                FinalTaskSubmissionState::DeliveryUnknown
            );
            assert!(matches!(
                submission
                    .send(&mut client, &cx, &McpRequestCancellation::new())
                    .await,
                Err(FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_))
            ));
            // Servicing a sibling flushes only the original request's deferred
            // cancellation; no fabricated Task ID or tasks/cancel is emitted.
            peer.result(3, tools());
            client
                .list_tools(&cx, &McpRequestCancellation::new(), None)
                .await
                .unwrap();
            let messages = peer.messages();
            assert_eq!(messages.iter().filter(|message| matches!(message, JsonRpcMessage::Request(request) if request.method == "tools/call")).count(), 1);
            assert!(!messages.iter().any(|message| matches!(message, JsonRpcMessage::Request(request) if request.method == "tasks/cancel")));
            assert!(cx.checkpoint().is_ok());
        }
    });
}
