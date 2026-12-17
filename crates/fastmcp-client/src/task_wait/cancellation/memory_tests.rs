use super::*;

#[test]
fn memory_driver_remote_request_wakes_a_poll_delay_and_stops_after_one_ack() {
    run(|cx| async move {
        let mut initial = task("working", None, 1);
        initial["pollIntervalMs"] = json!(600_001);
        let (mut client, handle, mut peer) = attached(&cx, initial).await;
        let mut driver = handle.into_driver(drive_policy());
        let before = serde_json::to_vec(driver.task()).unwrap();
        let control = driver.cancellation_handle();
        let local = McpRequestCancellation::new();
        {
            let mut driving = pin!(driver.drive_with_memory(&cx, &mut client, &local));
            poll_fn(|task_cx| {
                assert!(driving.as_mut().poll(task_cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(control.state(), FinalTaskCancellationState::Ready);
            control.request();
            peer.send_async(&cx, &response(3, json!({"resultType":"complete"})))
                .await
                .unwrap();
            assert_eq!(
                driving.await.unwrap(),
                FinalTaskWaitOutcome::CancellationRequested,
            );
        }
        let cancel = receive(&cx, &mut peer, "tasks/cancel", Some(3)).await;
        assert_eq!(cancel.params.unwrap()["taskId"], TASK_ID);
        assert_eq!(control.state(), FinalTaskCancellationState::Acknowledged);
        assert!(!local.is_cancel_requested());
        assert_eq!(serde_json::to_vec(driver.task()).unwrap(), before);
        assert!(matches!(driver.task(), FinalTask::Working(_)));
        control.request();
        assert_eq!(
            driver
                .drive_with_memory(&cx, &mut client, &local)
                .await
                .unwrap(),
            FinalTaskWaitOutcome::CancellationRequested,
        );
        assert_eq!(
            driver
                .drive_watching_with_memory(&cx, &mut client, &local)
                .await
                .unwrap(),
            FinalTaskWaitOutcome::CancellationRequested,
        );
        finish(&cx, &mut client, peer, vec![], 4).await;
    });
}

#[test]
fn memory_driver_cancellation_retires_its_watch_and_preserves_an_unrelated_request() {
    run(|cx| async move {
        for remote in [false, true] {
            let mut initial = task("working", None, 1);
            initial["pollIntervalMs"] = json!(600_001);
            let (mut client, handle, mut peer) = attached(&cx, initial).await;
            let mut driver = handle.into_driver(drive_policy());
            let before = serde_json::to_vec(driver.task()).unwrap();
            let control = driver.cancellation_handle();
            let local = McpRequestCancellation::new();
            let sibling_cancel = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &sibling_cancel, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(3)).await;

            let mut driving = Box::pin(driver.drive_watching_with_memory(&cx, &mut client, &local));
            poll_fn(|task_cx| {
                assert!(driving.as_mut().poll(task_cx).is_pending());
                Poll::Ready(())
            })
            .await;
            listen(&cx, &mut peer, 4).await;
            peer.send_async(&cx, &acknowledgement(4, json!([TASK_ID])))
                .await
                .unwrap();
            poll_fn(|task_cx| {
                assert!(driving.as_mut().poll(task_cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if remote {
                control.request();
            } else {
                local.cancel();
            }
            let mut server = cx
                .spawn(move |peer_cx| async move {
                    // The exact listen owner is retired before the mutation.
                    receive_cancel(&peer_cx, &mut peer, 4).await;
                    if remote {
                        let cancel = receive(&peer_cx, &mut peer, "tasks/cancel", Some(5)).await;
                        assert_eq!(cancel.params.unwrap()["taskId"], TASK_ID);
                        peer.send_async(&peer_cx, &response(5, json!({"resultType":"complete"})))
                            .await
                            .unwrap();
                    }
                    peer.send_async(&peer_cx, &tools_response(3)).await.unwrap();
                    peer
                })
                .unwrap();
            assert_eq!(
                driving.as_mut().await.unwrap(),
                if remote {
                    FinalTaskWaitOutcome::CancellationRequested
                } else {
                    FinalTaskWaitOutcome::ObservationCancelled
                },
            );
            drop(driving);
            assert_eq!(serde_json::to_vec(driver.task()).unwrap(), before);
            assert_eq!(
                control.state(),
                if remote {
                    FinalTaskCancellationState::Acknowledged
                } else {
                    FinalTaskCancellationState::Ready
                },
            );
            let live = McpRequestCancellation::new();
            let Some(crate::MemoryRequestEvent::Result(result)) =
                client.next_event(&cx, &live, &mut sibling).await.unwrap()
            else {
                panic!("Task cancellation must preserve the sibling request");
            };
            assert!(matches!(
                *result,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            if remote {
                assert_eq!(
                    driver
                        .drive_watching_with_memory(&cx, &mut client, &live)
                        .await
                        .unwrap(),
                    FinalTaskWaitOutcome::CancellationRequested,
                );
            }
            let peer = server.join(&cx).await.unwrap();
            finish(&cx, &mut client, peer, vec![], if remote { 6 } else { 5 }).await;
        }
    });
}

#[test]
fn memory_driver_dropped_cancel_and_late_ack_never_authorize_another_attempt() {
    run(|cx| async move {
        let (mut client, handle, mut peer) = attached(&cx, task("working", None, 1)).await;
        let mut driver = handle.into_driver(drive_policy());
        let before = serde_json::to_vec(driver.task()).unwrap();
        let control = driver.cancellation_handle();
        control.request();
        let local = McpRequestCancellation::new();
        {
            let mut driving = pin!(driver.drive_with_memory(&cx, &mut client, &local));
            poll_fn(|task_cx| {
                assert!(driving.as_mut().poll(task_cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let cancel = receive(&cx, &mut peer, "tasks/cancel", Some(3)).await;
            assert_eq!(cancel.params.unwrap()["taskId"], TASK_ID);
            assert_eq!(control.state(), FinalTaskCancellationState::Unconfirmed);
            // Drop while the peer can still commit and return its acknowledgement.
        }
        peer.send_async(&cx, &response(3, json!({"resultType":"complete"})))
            .await
            .unwrap();
        control.request();
        for watching in [false, true] {
            let outcome = if watching {
                driver
                    .drive_watching_with_memory(&cx, &mut client, &local)
                    .await
            } else {
                driver.drive_with_memory(&cx, &mut client, &local).await
            };
            assert_eq!(
                outcome.unwrap(),
                FinalTaskWaitOutcome::CancellationUnconfirmed
            );
        }
        assert_eq!(control.state(), FinalTaskCancellationState::Unconfirmed);
        assert_eq!(serde_json::to_vec(driver.task()).unwrap(), before);
        // Only the abandoned RPC's id-only cancellation and an unrelated core
        // request may follow. A late ACK is routed through the existing tombstone.
        finish(&cx, &mut client, peer, vec![3], 4).await;
    });
}

#[test]
fn memory_driver_remote_cancel_abandons_pending_host_input_without_replaying_it() {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    run(|cx| async move {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let owners = Arc::new(Mutex::new(Vec::new()));
        let retained = Arc::clone(&owners);
        let handlers =
            crate::ReverseRequestHandlers::new().with_modern_roots_list(move |_, owner, _| {
                observed.fetch_add(1, Ordering::SeqCst);
                retained.lock().unwrap().push(owner);
                Box::pin(std::future::pending())
            });
        let (mut client, handle, mut peer) =
            attached_with_handlers(&cx, input_task(1, false), handlers).await;
        let mut driver = handle.into_driver(drive_policy());
        let before = serde_json::to_vec(driver.task()).unwrap();
        let control = driver.cancellation_handle();
        let local = McpRequestCancellation::new();
        {
            let mut driving = pin!(driver.drive_with_memory(&cx, &mut client, &local));
            poll_fn(|task_cx| {
                assert!(driving.as_mut().poll(task_cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(owners.lock().unwrap()[0].is_open());
            control.request();
            peer.send_async(&cx, &response(3, json!({"resultType":"complete"})))
                .await
                .unwrap();
            assert_eq!(
                driving.await.unwrap(),
                FinalTaskWaitOutcome::CancellationRequested,
            );
        }
        receive(&cx, &mut peer, "tasks/cancel", Some(3)).await;
        let owner = owners.lock().unwrap()[0].clone();
        assert!(owner.is_cancel_requested());
        assert!(!owner.is_open());
        assert!(driver.input_resolution_interrupted());
        assert_eq!(serde_json::to_vec(driver.task()).unwrap(), before);
        assert_eq!(
            driver
                .drive_with_memory(&cx, &mut client, &local)
                .await
                .unwrap(),
            FinalTaskWaitOutcome::CancellationRequested,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        finish(&cx, &mut client, peer, vec![], 4).await;
    });
}

#[test]
fn memory_driver_remote_request_cannot_bypass_local_stop_retention_or_terminal_state() {
    run(|cx| async move {
        for mode in ["local-cancel", "expired", "terminal"] {
            let initial = task(
                if mode == "terminal" {
                    "completed"
                } else {
                    "working"
                },
                (mode == "expired").then_some(1),
                1,
            );
            let (mut client, handle, peer) = attached(&cx, initial).await;
            let mut driver = handle.into_driver(drive_policy());
            let before = serde_json::to_vec(driver.task()).unwrap();
            let control = driver.cancellation_handle();
            control.request();
            let local = McpRequestCancellation::new();
            if mode == "local-cancel" {
                local.cancel();
            }
            assert_eq!(
                driver
                    .drive_with_memory(&cx, &mut client, &local)
                    .await
                    .unwrap(),
                match mode {
                    "local-cancel" => FinalTaskWaitOutcome::ObservationCancelled,
                    "expired" => FinalTaskWaitOutcome::TaskExpired,
                    _ => FinalTaskWaitOutcome::Completed,
                },
            );
            assert_eq!(control.state(), FinalTaskCancellationState::Ready);
            assert_eq!(serde_json::to_vec(driver.task()).unwrap(), before);
            finish(&cx, &mut client, peer, vec![], 3).await;
        }
    });
}

#[test]
fn memory_driver_foreign_client_cannot_act_on_a_remote_cancellation_signal() {
    run(|cx| async move {
        let (mut first, handle, first_peer) = attached(&cx, task("working", None, 1)).await;
        let (mut other, _, other_peer) = attached(&cx, task("working", None, 1)).await;
        let mut driver = handle.into_driver(drive_policy());
        let control = driver.cancellation_handle();
        control.request();
        let local = McpRequestCancellation::new();
        for watching in [false, true] {
            let result = if watching {
                driver
                    .drive_watching_with_memory(&cx, &mut other, &local)
                    .await
            } else {
                driver.drive_with_memory(&cx, &mut other, &local).await
            };
            assert_eq!(result.unwrap_err().code, McpErrorCode::InvalidRequest);
        }
        assert_eq!(control.state(), FinalTaskCancellationState::Ready);
        finish(&cx, &mut first, first_peer, vec![], 3).await;
        finish(&cx, &mut other, other_peer, vec![], 3).await;
    });
}
