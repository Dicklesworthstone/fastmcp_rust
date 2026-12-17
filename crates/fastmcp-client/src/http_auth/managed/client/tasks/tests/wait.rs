//! Bounded waits over the same real OAuth/TLS peer as the individual Tasks verbs.

use super::*;

#[test]
fn managed_task_wait_honors_local_and_peer_polling_floors() {
    for (local, peer_interval) in [(250, 10), (1, 250)] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = peer.client(session).with_tasks();
            let (result, ()) = pair(
                client.wait_task_final(&cx, id(), Duration::from_millis(local), 4),
                async {
                    peer.discovery("access-one", true).await;
                    let mut working = task("working", "complete");
                    working["pollIntervalMs"] = json!(peer_interval);
                    let first = peer.rpc("tasks/get", "access-one", working, false).await;
                    // The existing 100ms no-contact assertion must see silence.
                    // Removing the real delay causes this to observe another TCP
                    // connection, rather than passing on a nominal policy value.
                    peer.no_more(&cx).await;
                    let second = peer
                        .rpc(
                            "tasks/get",
                            "access-one",
                            task("completed", "complete"),
                            false,
                        )
                        .await;
                    assert_ne!(first["id"], second["id"]);
                    assert_eq!(first["params"]["taskId"], "task-1");
                    assert_eq!(second["params"]["taskId"], "task-1");
                },
            )
            .await;
            assert!(matches!(result.unwrap().task, FinalTask::Completed { .. }));
            assert_eq!(client.cached_credential_generation(), Some(1));
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_task_wait_returns_all_actionable_variants_without_another_poll() {
    for status in ["input_required", "completed", "failed", "cancelled"] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = peer.client(session).with_tasks();
            let mut wire = task(status, "complete");
            if status == "failed" {
                wire["error"] = json!({
                    "code":-32001, "message":"task failed", "data":{"retained":true}
                });
            }
            let (result, ()) = pair(
                client.wait_task_final(&cx, id(), Duration::from_millis(1), 8),
                async {
                    peer.discovery("access-one", true).await;
                    peer.rpc("tasks/get", "access-one", wire.clone(), false)
                        .await;
                },
            )
            .await;
            // An input-required or failed task is not reinterpreted as success,
            // and neither is discarded just because the wait stopped polling.
            // Completed Task results preserve explicit defaults such as
            // `"isError": false` on the wire.
            assert_eq!(serde_json::to_value(result.unwrap()).unwrap(), wire);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_task_wait_returns_latest_working_snapshot_at_exact_poll_limit() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = peer.client(session).with_tasks();
        let (result, requests) = pair(
            client.wait_task_final(&cx, id(), Duration::from_millis(1), 3),
            async {
                peer.discovery("access-one", true).await;
                let mut requests = BTreeSet::new();
                for index in 0..3 {
                    let mut working = task("working", "complete");
                    working["statusMessage"] = json!(format!("working-{index}"));
                    let request = peer.rpc("tasks/get", "access-one", working, false).await;
                    assert!(requests.insert(request["id"].to_string()));
                }
                requests
            },
        )
        .await;
        let result = result.unwrap();
        assert!(matches!(&result.task, FinalTask::Working(_)));
        assert_eq!(
            result.task.base().status_message.as_deref(),
            Some("working-2")
        );
        assert_eq!(requests.len(), 3);
        assert_eq!(client.cached_credential_generation(), Some(1));
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_task_wait_interrupts_idle_delay_on_cancellation_or_session_close() {
    for close_session in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = peer.client(session.clone()).with_tasks();
            let cancellation = McpRequestCancellation::new();
            let (result, ()) = pair(
                client.wait_task_final_with_cancellation(
                    &cx,
                    &cancellation,
                    id(),
                    Duration::from_secs(60),
                    8,
                ),
                async {
                    peer.discovery("access-one", true).await;
                    peer.rpc(
                        "tasks/get",
                        "access-one",
                        task("working", "complete"),
                        false,
                    )
                    .await;
                    peer.no_more(&cx).await;
                    if close_session {
                        session.close();
                    } else {
                        cancellation.cancel();
                    }
                },
            )
            .await;
            if close_session {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(OAuthSessionError::Closed))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(
                        OAuthSessionError::Cancelled
                    ))
                ));
            }
            assert_eq!(client.cached_credential_generation(), None);
            assert!(!cx.is_cancel_requested());
            peer.no_more(&cx).await;
            if !close_session {
                assert!(session.check(&cx, &McpRequestCancellation::new()).is_ok());
                let (resumed, ()) = pair(client.get_task_final(&cx, id()), async {
                    peer.discovery("access-one", true).await;
                    peer.rpc(
                        "tasks/get",
                        "access-one",
                        task("working", "complete"),
                        false,
                    )
                    .await;
                })
                .await;
                assert!(
                    resumed.is_ok(),
                    "only the cancelled operation lost its connection"
                );
            }
        });
    }
}

#[test]
fn managed_task_wait_deadline_covers_idle_time_without_poll_reset() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = peer.client(session).with_tasks();
        // Establish discovery under the ordinary generous fixture timeout.
        let (primed, ()) = pair(client.get_task_final(&cx, id()), async {
            peer.discovery("access-one", true).await;
            peer.rpc(
                "tasks/get",
                "access-one",
                task("working", "complete"),
                false,
            )
            .await;
        })
        .await;
        primed.unwrap();
        client.operation_timeout = Duration::from_secs(2);
        let (result, _) = pair(
            client.wait_task_final(&cx, id(), Duration::from_secs(60), 8),
            peer.rpc(
                "tasks/get",
                "access-one",
                task("working", "complete"),
                false,
            ),
        )
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Session(OAuthSessionError::TimedOut))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        assert!(!cx.is_cancel_requested());
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_task_wait_keeps_one_credential_generation_until_the_operation_ends() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = peer.client(session.clone()).with_tasks();
        let (result, ()) = pair(
            client.wait_task_final(&cx, id(), Duration::from_millis(1), 8),
            async {
                peer.discovery("access-one", true).await;
                peer.rpc(
                    "tasks/get",
                    "access-one",
                    task("working", "complete"),
                    false,
                )
                .await;
                renew(&session);
                // Renewal is now due, but the running wait still has its original
                // valid credential and deadline. A token exchange here is wrong.
                peer.rpc(
                    "tasks/get",
                    "access-one",
                    task("completed", "complete"),
                    false,
                )
                .await;
            },
        )
        .await;
        assert!(matches!(result.unwrap().task, FinalTask::Completed { .. }));
        assert_eq!(client.cached_credential_generation(), Some(1));
        let (next, ()) = pair(client.get_task_final(&cx, id()), async {
            peer.token(true).await;
            peer.discovery("access-two", true).await;
            peer.rpc(
                "tasks/get",
                "access-two",
                task("completed", "complete"),
                false,
            )
            .await;
        })
        .await;
        assert!(next.is_ok());
        assert_eq!(client.cached_credential_generation(), Some(2));
    });
}

#[test]
fn managed_task_wait_invalid_bounds_and_precancellation_refuse_before_contact() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut disabled = peer.client(session.clone());
        assert!(matches!(
            disabled
                .wait_task_final(&cx, id(), Duration::from_millis(1), 1)
                .await,
            Err(ManagedHttpClientError::InvalidPolicy)
        ));
        let mut client = peer.client(session).with_tasks();
        for (interval, count) in [
            (Duration::ZERO, 1),
            (Duration::from_millis(1), 0),
            (Duration::from_secs(60) + Duration::from_nanos(1), 1),
            (Duration::from_millis(1), MAX_TASK_WAIT_POLLS + 1),
            (Duration::MAX, 1),
        ] {
            assert!(matches!(
                client.wait_task_final(&cx, id(), interval, count).await,
                Err(ManagedHttpClientError::InvalidPolicy)
            ));
        }
        let cancelled = McpRequestCancellation::new();
        cancelled.cancel();
        assert!(matches!(
            client
                .wait_task_final_with_cancellation(
                    &cx,
                    &cancelled,
                    id(),
                    Duration::from_millis(1),
                    1
                )
                .await,
            Err(ManagedHttpClientError::Session(
                OAuthSessionError::Cancelled
            ))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_task_wait_interval_policy_preserves_unbounded_peer_delay_and_valid_edges() {
    assert!(admit_wait(Duration::from_millis(1), 1).is_ok());
    assert!(admit_wait(Duration::from_secs(60), MAX_TASK_WAIT_POLLS).is_ok());
    for (hint, floor, expected) in [
        (None, 5, 5),
        (Some(1), 5, 5),
        (Some(50), 5, 50),
        (Some(u64::MAX), 5, u64::MAX),
    ] {
        let mut wire = task("working", "complete");
        if let Some(hint) = hint {
            wire["pollIntervalMs"] = json!(hint);
        } else {
            wire.as_object_mut().unwrap().remove("pollIntervalMs");
        }
        let snapshot: FinalGetTaskResult = serde_json::from_str(&wire.to_string()).unwrap();
        assert_eq!(
            poll_interval(&snapshot.task, Duration::from_millis(floor)).unwrap(),
            Duration::from_millis(expected)
        );
    }
}

#[test]
fn managed_task_wait_abandonment_retires_local_owner_without_remote_cancellation() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = peer.client(session.clone()).with_tasks();
        {
            let mut operation =
                Box::pin(client.wait_task_final(&cx, id(), Duration::from_secs(60), 8));
            let mut server = Box::pin(async {
                peer.discovery("access-one", true).await;
                peer.rpc(
                    "tasks/get",
                    "access-one",
                    task("working", "complete"),
                    false,
                )
                .await;
                peer.no_more(&cx).await;
            });
            poll_fn(|task| {
                assert!(operation.as_mut().poll(task).is_pending());
                server.as_mut().poll(task)
            })
            .await;
            // Dropping the pending wait must not put its connection back or
            // emit a tasks/cancel request using an unobserved task snapshot.
        }
        assert_eq!(client.cached_credential_generation(), None);
        assert!(!cx.is_cancel_requested());
        assert!(session.check(&cx, &McpRequestCancellation::new()).is_ok());
        peer.no_more(&cx).await;
        let (result, ()) = pair(client.get_task_final(&cx, id()), async {
            peer.discovery("access-one", true).await;
            peer.rpc(
                "tasks/get",
                "access-one",
                task("working", "complete"),
                false,
            )
            .await;
        })
        .await;
        assert!(matches!(result.unwrap().task, FinalTask::Working(_)));
    });
}

mod resolve;
mod tool_events;
mod watch;

#[test]
fn managed_task_wait_requires_live_retention_before_returning_the_first_snapshot() {
    for expired in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = peer.client(session).with_tasks();
            let (result, ()) = pair(
                client.wait_task_final(&cx, id(), Duration::from_millis(1), 1),
                async {
                    peer.discovery("access-one", true).await;
                    let mut value = finite_task("completed", "complete", Duration::from_secs(60));
                    if expired {
                        value["ttlMs"] = json!(1);
                    }
                    peer.rpc("tasks/get", "access-one", value, false).await;
                },
            )
            .await;
            if expired {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InvalidRequest)
                    })
                ));
            } else {
                assert!(matches!(result.unwrap().task, FinalTask::Completed { .. }));
            }
            assert_eq!(
                client.cached_credential_generation(),
                (!expired).then_some(1)
            );
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_task_wait_preserves_creation_identity_across_authoritative_retention_changes() {
    for changed_creation in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = peer.client(session).with_tasks();
            let (result, ()) = pair(
                client.wait_task_final(&cx, id(), Duration::from_millis(1), 2),
                async {
                    peer.discovery("access-one", true).await;
                    let first = finite_task("working", "complete", Duration::from_secs(60));
                    peer.rpc("tasks/get", "access-one", first, false).await;
                    let mut next = task("completed", "complete");
                    // The control is the SAME creation instant in another time
                    // zone, and removes finite retention while the old TTL lives.
                    next["createdAt"] = json!(if changed_creation {
                        "1970-01-01T02:00:01+02:00"
                    } else {
                        "1970-01-01T02:00:00+02:00"
                    });
                    peer.rpc("tasks/get", "access-one", next, false).await;
                },
            )
            .await;
            if changed_creation {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InvalidRequest)
                    })
                ));
            } else {
                assert!(matches!(result.unwrap().task, FinalTask::Completed { .. }));
            }
            assert_eq!(
                client.cached_credential_generation(),
                (!changed_creation).then_some(1)
            );
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_task_wait_expires_during_a_long_poll_delay_without_another_read() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = peer.client(session.clone()).with_tasks();
        let (result, ()) = asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(5),
            Box::pin(pair(
                client.wait_task_final(&cx, id(), Duration::from_secs(60), 8),
                async {
                    peer.discovery("access-one", true).await;
                    peer.rpc(
                        "tasks/get",
                        "access-one",
                        finite_task("working", "complete", Duration::from_secs(2)),
                        false,
                    )
                    .await;
                },
            )),
        )
        .await
        .expect("Task retention must beat the longer managed operation deadline");
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Request {
                code: Some(McpErrorCode::InvalidRequest)
            })
        ));
        assert_eq!(client.cached_credential_generation(), None);
        assert!(session.check(&cx, &McpRequestCancellation::new()).is_ok());
        assert!(!cx.is_cancel_requested());
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_task_creation_driver_retains_receipt_and_reconciles_before_host_input() {
    use crate::ReverseRequestHandlers;
    use fastmcp_protocol::{ClientCapabilities, RootsCapability};
    use std::sync::atomic::{AtomicUsize, Ordering};

    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let called = calls.clone();
        let handlers = ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
            called.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
        });
        let mut client = peer.client(session.clone()).with_tasks();
        client.builder = client
            .builder
            .clone()
            .capabilities(ClientCapabilities {
                roots: Some(RootsCapability {
                    list_changed: false,
                }),
                ..ClientCapabilities::default()
            })
            .reverse_request_handlers(handlers);
        let mut receipt = task("input_required", "task");
        receipt["pollIntervalMs"] = json!(250);
        let created: fastmcp_protocol::CreateTaskResult =
            serde_json::from_str(&receipt.to_string()).unwrap();
        let mut driver = client
            .task_driver_from_created(&cx, &created, FinalTaskDrivePolicy::default())
            .unwrap();
        assert_eq!(
            serde_json::to_string(driver.task()).unwrap(),
            serde_json::to_string(&created.task).unwrap(),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(client.cached_credential_generation(), None);
        peer.no_more(&cx).await;

        // A shared login is not driver ownership, even before a cached native
        // connection exists or after credential renewal becomes due.
        let mut sibling = peer.client(session.clone()).with_tasks();
        renew(&session);
        assert!(matches!(
            sibling.drive_task_final(&cx, &mut driver).await,
            Err(ManagedHttpClientError::TaskDriverOwnerMismatch),
        ));
        peer.no_more(&cx).await;
        let (outcome, ()) = pair(client.drive_task_final(&cx, &mut driver), async {
            peer.token(true).await;
            peer.discovery("access-two", true).await;
            // Neither a get nor host input may shorten the creation's floor.
            peer.no_more(&cx).await;
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let first = peer
                .rpc(
                    "tasks/get",
                    "access-two",
                    task("input_required", "complete"),
                    false,
                )
                .await;
            assert_eq!(first["params"]["taskId"], "task-1");
            let update = peer
                .rpc(
                    "tasks/update",
                    "access-two",
                    json!({"resultType":"complete"}),
                    false,
                )
                .await;
            assert_ne!(update["id"], first["id"]);
            assert_eq!(
                update["params"]["inputResponses"],
                json!({"roots":{"roots":[]}})
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            // An unchanged authoritative input snapshot cannot replay its
            // callback or update after an acknowledged submission.
            peer.rpc(
                "tasks/get",
                "access-two",
                task("input_required", "complete"),
                false,
            )
            .await;
            peer.rpc(
                "tasks/get",
                "access-two",
                task("completed", "complete"),
                false,
            )
            .await;
        })
        .await;
        assert_eq!(outcome.unwrap(), FinalTaskWaitOutcome::Completed);
        assert!(matches!(driver.task(), FinalTask::Completed { .. }));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(client.cached_credential_generation(), Some(2));
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_task_creation_driver_rejects_replaced_identity_without_losing_receipt() {
    use crate::ReverseRequestHandlers;
    use fastmcp_protocol::{ClientCapabilities, RootsCapability};
    use std::sync::atomic::{AtomicUsize, Ordering};

    for replace_id in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let calls = Arc::new(AtomicUsize::new(0));
            let called = calls.clone();
            let mut client = peer.client(session).with_tasks();
            client.builder = client
                .builder
                .clone()
                .capabilities(ClientCapabilities {
                    roots: Some(RootsCapability {
                        list_changed: false,
                    }),
                    ..ClientCapabilities::default()
                })
                .reverse_request_handlers(ReverseRequestHandlers::new().with_modern_roots_list(
                    move |_, _, _| {
                        called.fetch_add(1, Ordering::SeqCst);
                        Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
                    },
                ));
            let created: fastmcp_protocol::CreateTaskResult =
                serde_json::from_str(&task("input_required", "task").to_string()).unwrap();
            let mut driver = client
                .task_driver_from_created(&cx, &created, FinalTaskDrivePolicy::default())
                .unwrap();
            let (outcome, ()) = pair(client.drive_task_final(&cx, &mut driver), async {
                peer.discovery("access-one", true).await;
                let mut replaced = task("input_required", "complete");
                if replace_id {
                    replaced["taskId"] = json!("another-task");
                } else {
                    replaced["createdAt"] = json!("2026-07-29T12:00:00Z");
                    replaced["lastUpdatedAt"] = replaced["createdAt"].clone();
                }
                peer.rpc("tasks/get", "access-one", replaced, false).await;
            })
            .await;
            assert!(outcome.is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                serde_json::to_string(driver.task()).unwrap(),
                serde_json::to_string(&created.task).unwrap(),
            );
            assert_eq!(client.cached_credential_generation(), None);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_task_creation_driver_cannot_refresh_expired_original_retention() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = peer.client(session).with_tasks();
        let mut receipt = task("input_required", "task");
        receipt["createdAt"] = json!("1970-01-01T00:00:00Z");
        receipt["ttlMs"] = json!(1);
        let created: fastmcp_protocol::CreateTaskResult =
            serde_json::from_str(&receipt.to_string()).unwrap();
        let mut driver = client
            .task_driver_from_created(&cx, &created, FinalTaskDrivePolicy::default())
            .unwrap();
        // Adoption preserves already-delivered data, but an expired creation
        // cannot authorize a get that replaces its retention or any input work.
        peer.no_more(&cx).await;
        let (outcome, ()) = pair(
            client.drive_task_final(&cx, &mut driver),
            peer.discovery("access-one", true),
        )
        .await;
        assert_eq!(outcome.unwrap(), FinalTaskWaitOutcome::TaskExpired);
        assert_eq!(
            serde_json::to_string(driver.task()).unwrap(),
            serde_json::to_string(&created.task).unwrap(),
        );
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_task_creation_driver_requires_valid_receipt_and_live_local_selection() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let created: fastmcp_protocol::CreateTaskResult =
            serde_json::from_str(&task("working", "task").to_string()).unwrap();
        let mut client = peer.client(session.clone());
        assert!(matches!(
            client.task_driver_from_created(&cx, &created, FinalTaskDrivePolicy::default()),
            Err(ManagedHttpClientError::InvalidPolicy),
        ));
        client = client.with_tasks();
        let mut malformed = created.clone();
        if let FinalTask::Working(base) = &mut malformed.task {
            base.status = fastmcp_protocol::tasks_extension::TaskStatus::Completed;
        } else {
            panic!("working receipt expected");
        }
        assert!(matches!(
            client.task_driver_from_created(&cx, &malformed, FinalTaskDrivePolicy::default()),
            Err(ManagedHttpClientError::Request {
                code: Some(McpErrorCode::InvalidRequest)
            }),
        ));
        let mut closed = peer.client(session.clone()).with_tasks();
        closed.close();
        assert!(matches!(
            closed.task_driver_from_created(&cx, &created, FinalTaskDrivePolicy::default()),
            Err(ManagedHttpClientError::Closed),
        ));
        session.close();
        assert!(matches!(
            client.task_driver_from_created(&cx, &created, FinalTaskDrivePolicy::default()),
            Err(ManagedHttpClientError::Session(OAuthSessionError::Closed)),
        ));
        peer.no_more(&cx).await;
    });
}
