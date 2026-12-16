//! Submission custody through the actual bounded memory client and executor.

use super::*;
use std::pin::Pin;

async fn pending<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|task| {
        assert!(future.as_mut().poll(task).is_pending());
        Poll::Ready(())
    })
    .await;
}

fn assert_send<F: Future + Send>(future: F) -> F {
    future
}

async fn submitted_result(
    cx: &Cx,
    client: &mut MemoryClient,
    submission: &mut FinalTaskSubmission,
) -> FinalToolCallOutcome {
    loop {
        match assert_send(submission.next_event(client, cx))
            .await
            .unwrap()
        {
            Some(FinalTaskSubmissionEvent::Result(result)) => return *result,
            Some(FinalTaskSubmissionEvent::Notification(_)) => {}
            None => panic!("the submission must return its exact outcome"),
        }
    }
}

#[test]
fn memory_task_submission_checks_sender_limit_before_preparing() {
    run(|cx| async move {
        let (mut client, mut peer) = crate::memory::tests::bounded_client(
            &cx,
            MemoryClient::builder(info()).with_tasks(),
            discovery(json!({(TASKS): {}})),
            1024,
        )
        .await;
        let error = client
            .prepare_task_submission("work", json!({"value": "x".repeat(1024)}))
            .unwrap_err();
        assert!(matches!(error, FinalTaskSubmissionError::NotDispatched(_)));
        assert_eq!(error.cause().unwrap().message, crate::TRANSPORT_CODEC_ERROR);
        assert_eq!(client.next_id, 2);
        assert!(client.executor.pending_records().is_empty());
        pending(pin!(peer.recv_async(&cx))).await;

        let live = McpRequestCancellation::new();
        let mut valid = client
            .prepare_task_submission("work", json!({"value": "x"}))
            .unwrap();
        assert_eq!(valid.state(), FinalTaskSubmissionState::Prepared);
        valid.send(&mut client, &cx, &live).await.unwrap();
        let request = receive(&cx, &mut peer, "tools/call", Some(2)).await;
        assert_tasks_metadata(&request);
        peer.send_async(&cx, &response(2, task_receipt()))
            .await
            .unwrap();
        assert!(matches!(
            submitted_result(&cx, &mut client, &mut valid).await,
            FinalToolCallOutcome::Task(_)
        ));
        assert_eq!(valid.state(), FinalTaskSubmissionState::Resolved);
    });
}

#[test]
fn memory_task_submission_prepares_without_effects_and_preserves_every_result_family() {
    run(|cx| async move {
        for family in ["complete", "input", "task"] {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let arguments =
                json!({"application_idempotency_key":"owned-by-app", "value":"résumé 東京"});
            let mut submission = client
                .prepare_task_submission("work", arguments.clone())
                .unwrap();
            assert_eq!(submission.state(), FinalTaskSubmissionState::Prepared);
            assert!(submission.request_id().is_none());
            assert_eq!(client.next_id, 2);
            assert!(client.executor.pending_records().is_empty());
            drop(submission.send(&mut client, &cx, &live));
            assert_eq!(submission.state(), FinalTaskSubmissionState::Prepared);

            let (mut other, mut other_peer) = connected(&cx).await;
            assert!(matches!(
                submission.send(&mut other, &cx, &live).await,
                Err(FinalTaskSubmissionError::DifferentClient),
            ));
            assert_eq!(submission.state(), FinalTaskSubmissionState::Prepared);
            assert_eq!(other.next_id, 2);
            pending(std::pin::pin!(other_peer.recv_async(&cx))).await;

            assert_send(submission.send(&mut client, &cx, &live))
                .await
                .unwrap();
            assert_eq!(
                submission.state(),
                FinalTaskSubmissionState::AwaitingResponse
            );
            assert_eq!(submission.request_id(), Some(&RequestId::Number(2)));
            let request = receive(&cx, &mut peer, "tools/call", Some(2)).await;
            assert_tasks_metadata(&request);
            let parameters = request.params.unwrap();
            assert_eq!(parameters["arguments"], arguments);
            assert_eq!(
                parameters.as_object().unwrap().len(),
                3,
                "no Task preference is injected"
            );
            assert!(matches!(
                submission.next_event(&mut other, &cx).await,
                Err(FinalTaskSubmissionError::DifferentClient),
            ));
            assert_eq!(
                submission.state(),
                FinalTaskSubmissionState::AwaitingResponse
            );
            assert!(matches!(
                submission.send(&mut client, &cx, &live).await,
                Err(FinalTaskSubmissionError::InvalidState),
            ));
            let wire = match family {
                "complete" => {
                    json!({"resultType":"complete", "content":[{"type":"text", "text":"done"}], "vendor":{"kept":true}})
                }
                "input" => {
                    json!({"resultType":"input_required", "requestState":"explicit-continuation-only"})
                }
                _ => task_receipt(),
            };
            peer.send_async(&cx, &response(2, wire)).await.unwrap();
            match (
                family,
                submitted_result(&cx, &mut client, &mut submission).await,
            ) {
                ("complete", FinalToolCallOutcome::Complete(result)) => {
                    assert!(
                        serde_json::to_string(&result.payload)
                            .unwrap()
                            .contains("done")
                    );
                    assert!(
                        result
                            .extras
                            .members()
                            .iter()
                            .any(|member| member.name == "vendor")
                    );
                }
                ("input", FinalToolCallOutcome::InputRequired(result)) => {
                    assert_eq!(result.request_state(), Some("explicit-continuation-only"));
                }
                ("task", FinalToolCallOutcome::Task(result)) => {
                    assert_eq!(
                        result.task.base().task_id.as_str(),
                        "memory-created-after-input"
                    );
                    assert!(
                        serde_json::to_string(&result)
                            .unwrap()
                            .contains("résumé 東京")
                    );
                }
                _ => panic!("the exact initial outcome family must survive"),
            }
            assert_eq!(submission.state(), FinalTaskSubmissionState::Resolved);
            assert!(
                submission
                    .next_event(&mut client, &cx)
                    .await
                    .unwrap()
                    .is_none()
            );
            submission.close();
            assert_eq!(submission.state(), FinalTaskSubmissionState::Resolved);
            assert_eq!(client.next_id, 3);
            pending(std::pin::pin!(peer.recv_async(&cx))).await;
            assert!(cx.checkpoint().is_ok());
        }
    });
}

#[test]
fn memory_task_submission_capacity_cancel_and_drop_prove_no_publication() {
    run(|cx| async move {
        for cancel in [false, true] {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            let token = McpRequestCancellation::new();
            let mut submission = client.prepare_task_submission("work", json!({})).unwrap();
            let mut send = Box::pin(submission.send(&mut client, &cx, &token));
            pending(send.as_mut()).await;
            if cancel {
                token.cancel();
                assert!(matches!(
                    send.as_mut().await,
                    Err(FinalTaskSubmissionError::NotDispatched(_))
                ));
            }
            drop(send);
            assert_eq!(submission.state(), FinalTaskSubmissionState::NotDispatched);
            assert_eq!(client.next_id, 3);
            assert_eq!(client.executor.pending_records().len(), 1);
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            peer.send_async(&cx, &response(2, tools())).await.unwrap();
            assert!(matches!(
                client.next_event(&cx, &live, &mut sibling).await.unwrap(),
                Some(MemoryRequestEvent::Result(_))
            ));
            assert!(matches!(
                submission.send(&mut client, &cx, &live).await,
                Err(FinalTaskSubmissionError::InvalidState)
            ));
            pending(std::pin::pin!(peer.recv_async(&cx))).await;

            let mut fresh = client.prepare_task_submission("fresh", json!({})).unwrap();
            fresh.send(&mut client, &cx, &live).await.unwrap();
            receive(&cx, &mut peer, "tools/call", Some(3)).await;
            peer.send_async(&cx, &response(3, task_receipt()))
                .await
                .unwrap();
            assert!(matches!(
                submitted_result(&cx, &mut client, &mut fresh).await,
                FinalToolCallOutcome::Task(_)
            ));
            assert!(cx.checkpoint().is_ok());
        }
    });
}

#[test]
fn memory_task_submission_dropped_read_resumes_one_execution_and_cannot_change_origin() {
    run(|cx| async move {
        for cancel_origin in [false, true] {
            let (mut client, mut peer) = connected(&cx).await;
            let origin = Cx::for_testing();
            let live = McpRequestCancellation::new();
            let mut submission = client.prepare_task_submission("work", json!({})).unwrap();
            submission.send(&mut client, &origin, &live).await.unwrap();
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            let mut waiting = Box::pin(submission.next_event(&mut client, &cx));
            pending(waiting.as_mut()).await;
            drop(waiting);
            assert_eq!(
                submission.state(),
                FinalTaskSubmissionState::AwaitingResponse
            );
            if cancel_origin {
                origin.cancel_with(asupersync::types::CancelKind::User, None);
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
                    submission.send(&mut client, &cx, &live).await,
                    Err(FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_))
                ));
            } else {
                peer.send_async(&cx, &response(2, task_receipt()))
                    .await
                    .unwrap();
                assert!(matches!(
                    submitted_result(&cx, &mut client, &mut submission).await,
                    FinalToolCallOutcome::Task(_)
                ));
            }
            assert_eq!(client.next_id, 3);
            assert!(cx.checkpoint().is_ok());
        }
    });
}

#[test]
fn memory_task_submission_distinguishes_local_rejection_from_a_peer_error_after_commit() {
    run(|cx| async move {
        let (mut client, mut peer) = connected(&cx).await;
        let live = McpRequestCancellation::new();
        assert!(matches!(
            client.prepare_task_submission("work", json!([])),
            Err(FinalTaskSubmissionError::NotDispatched(_))
        ));
        assert_eq!(client.next_id, 2);
        pending(std::pin::pin!(peer.recv_async(&cx))).await;
        let mut submission = client.prepare_task_submission("work", json!({})).unwrap();
        submission.send(&mut client, &cx, &live).await.unwrap();
        receive(&cx, &mut peer, "tools/call", Some(2)).await;
        let failure = serde_json::from_value(json!({
            "jsonrpc":"2.0", "id":2,
            "error":{"code":-32603, "message":"private application diagnostic"},
        }))
        .unwrap();
        peer.send_async(&cx, &failure).await.unwrap();
        let error = submission.next_event(&mut client, &cx).await.unwrap_err();
        assert!(matches!(
            error,
            FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_)
        ));
        assert!(
            error
                .cause()
                .unwrap()
                .message
                .contains("private application diagnostic")
        );
        assert!(!format!("{error:?} {error}").contains("private application diagnostic"));
        assert_eq!(
            submission.state(),
            FinalTaskSubmissionState::DeliveryUnknown
        );
        assert_eq!(client.next_id, 3);
        pending(std::pin::pin!(peer.recv_async(&cx))).await;
    });
}
