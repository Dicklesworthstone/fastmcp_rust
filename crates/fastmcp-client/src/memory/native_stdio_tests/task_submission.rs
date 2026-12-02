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
        {
            Some(FinalTaskSubmissionEvent::Result(result)) => return *result,
            Some(FinalTaskSubmissionEvent::Notification(_)) => {}
            None => panic!("native submission must return its exact outcome"),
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
                // The inner transport must finish its Drop before this owner
                // classifies a partial frame. Removing that observation makes
                // the partial/flush cases falsely safe to retry.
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
