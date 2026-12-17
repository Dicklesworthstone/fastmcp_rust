//! Owned Task submission and uncertain response delivery through real native pipes.

#![cfg(all(unix, feature = "tasks"))]
#![recursion_limit = "512"]
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
use fastmcp_rust::{
    ApplicationTaskSupervisor, AsyncStdioClient, AuthContext, AuthProvider, AuthRequest,
    ClientInfo, Cx, FileFinalTaskStore, FileFinalTaskStoreConfig, FinalTask,
    FinalTaskAccessMetadata, FinalTaskCallToolResult, FinalTaskId, FinalTaskOperation,
    FinalTaskRetentionDeadline, FinalTaskRuntime, FinalTaskRuntimeConfig, FinalTaskStore,
    FinalTaskSubmissionError, FinalTaskSubmissionEvent, FinalTaskSubmissionState,
    FinalTaskSupervisorFuture, FinalTaskSupervisorHandoff, FinalTaskTimestamp,
    FinalTaskWorkDescriptor, FinalToolCallOutcome, InMemoryFinalTaskStore, McpContext, McpError,
    McpErrorCode, McpRequestCancellation, McpResult, MemorySubscriptionEvent,
    MemorySubscriptionExecution, Sha256Digest, SubscriptionFilter, TaskAccessAction,
    TaskAccessAuthorizer, TaskExecutionAuthorizer, create_native_pipe, json, modern, tool,
};
use sha2::{Digest, Sha256};

#[tool(tasks)]
async fn submitted_background(
    ctx: &McpContext,
    label: String,
) -> McpResult<fastmcp_rust::FinalToolOutcome> {
    ctx.checkpoint()?;
    Ok(fastmcp_rust::FinalToolOutcome::CreateTask {
        work_descriptor: FinalTaskWorkDescriptor::new(json!({"label":label}))?,
        status_message: Some("accepted by the native Task service".to_owned()),
    })
}

struct CompleteSubmittedTask(Arc<Mutex<Vec<FinalTaskId>>>);

impl ApplicationTaskSupervisor for CompleteSubmittedTask {
    fn resume<'a>(
        &'a self,
        cx: &'a Cx,
        handoff: FinalTaskSupervisorHandoff,
    ) -> FinalTaskSupervisorFuture<'a> {
        Box::pin(async move {
            assert!(cx.blocking_pool_handle().is_none());
            let FinalTaskSupervisorHandoff::Initial(work) = handoff else {
                panic!("this tool creates one initial attempt");
            };
            self.0.lock().unwrap().push(work.task_id().clone());
            let result: FinalTaskCallToolResult = serde_json::from_value(json!({
                "content":[{"type":"text", "text":work.work_descriptor().as_value()["label"]}],
            }))
            .unwrap();
            work.complete_task_with_cx(cx, result, None).await?;
            Ok(())
        })
    }
}

#[test]
fn public_native_task_submission_retains_real_accepted_work_after_response_abandonment() {
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                let tasks = FinalTaskRuntime::in_memory(
                    FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
                    Arc::new(|_| {}),
                );
                let started = Arc::new(Mutex::new(Vec::new()));
                let server = modern::ServerBuilder::new("owned-task-peer", "1")
                    .tool(SubmittedBackground)
                    .final_tasks(tasks.clone())
                    .unwrap()
                    .task_supervisor(Arc::new(CompleteSubmittedTask(Arc::clone(&started))))
                    .build();
                let (server_input, client_output) = create_native_pipe(&cx).unwrap();
                let (client_input, server_output) = create_native_pipe(&cx).unwrap();
                let mut serving = cx
                    .spawn(move |server_cx| async move {
                        server
                            .serve_stdio_io(&server_cx, server_input, server_output)
                            .await
                    })
                    .unwrap();
                let mut client = AsyncStdioClient::builder(ClientInfo {
                    name: "owned-task-consumer".to_owned(),
                    version: "1".to_owned(),
                })
                .with_tasks()
                .connect_stdio_io(&cx, client_input, client_output)
                .await
                .unwrap();
                let live = McpRequestCancellation::new();
                for (index, abandon) in [false, true].into_iter().enumerate() {
                    let mut submission: modern::FinalTaskSubmission = client
                        .prepare_task_submission(
                            "submitted_background",
                            json!({"label":"retained result"}),
                        )
                        .unwrap();
                    let _: fastmcp_rust::prelude::FinalTaskSubmissionState = submission.state();
                    submission.send(&mut client, &cx, &live).await.unwrap();
                    let task_id = if abandon {
                        // The worker's actual entry proves the store accepted the
                        // Task. Discard local response observation before reading
                        // the handle, as after loss of an application waiter.
                        loop {
                            if started.lock().unwrap().len() > index {
                                break;
                            }
                            asupersync::runtime::yield_now().await;
                        }
                        submission.close();
                        assert_eq!(
                            submission.state(),
                            FinalTaskSubmissionState::DeliveryUnknown
                        );
                        assert!(matches!(
                            submission.next_event(&mut client, &cx).await,
                            Err(FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_))
                        ));
                        assert!(matches!(
                            submission.send(&mut client, &cx, &live).await,
                            Err(FinalTaskSubmissionError::TaskCreationDeliveryUnknown(_))
                        ));
                        // This is an independent trusted application observation,
                        // never a handle invented by the client after uncertainty.
                        started.lock().unwrap()[index].clone()
                    } else {
                        loop {
                            match submission.next_event(&mut client, &cx).await.unwrap() {
                                Some(FinalTaskSubmissionEvent::Result(result)) => {
                                    let FinalToolCallOutcome::Task(created) = *result else {
                                        panic!("the typed result must retain the Task family");
                                    };
                                    assert_eq!(
                                        submission.state(),
                                        FinalTaskSubmissionState::Resolved
                                    );
                                    break created.task.base().task_id.clone();
                                }
                                Some(FinalTaskSubmissionEvent::Notification(_)) => {}
                                None => panic!("accepted work must retain its Task receipt"),
                            }
                        }
                    };
                    loop {
                        if matches!(
                            tasks.get_task(&task_id).unwrap().task,
                            FinalTask::Completed { .. }
                        ) {
                            break;
                        }
                        asupersync::runtime::yield_now().await;
                    }
                    let attached = client.attach_final_task(&cx, &live, task_id).await.unwrap();
                    assert!(matches!(attached.task(), FinalTask::Completed { .. }));
                    assert!(
                        serde_json::to_string(attached.task())
                            .unwrap()
                            .contains("retained result")
                    );
                    assert_eq!(
                        started.lock().unwrap().len(),
                        index + 1,
                        "no automatic replay or remote Task cancellation"
                    );
                    client.list_tools(&cx, &live, None).await.unwrap();
                }
                client.close(&cx).unwrap();
                serving.join(&cx).await.unwrap().unwrap();
                assert!(cx.checkpoint().is_ok());
                assert!(!tasks.is_task_service_ready());
            },
        ))
        .await
        .expect("Task submission must stay on the caller's bounded runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

fn committed_time(step: usize) -> FinalTaskTimestamp {
    FinalTaskTimestamp::parse(format!("2090-07-28T12:00:{step:02}.000Z")).unwrap()
}

struct ClockedTaskSupervisor {
    stage: Arc<AtomicUsize>,
    receipts: Arc<Mutex<Vec<FinalTask>>>,
}

impl ClockedTaskSupervisor {
    async fn wait_for_stage(&self, cx: &Cx, stage: usize) -> McpResult<()> {
        while self.stage.load(Ordering::Acquire) < stage {
            cx.checkpoint().map_err(|_| McpError::request_cancelled())?;
            asupersync::runtime::yield_now().await;
        }
        Ok(())
    }
}

impl ApplicationTaskSupervisor for ClockedTaskSupervisor {
    fn resume<'a>(
        &'a self,
        cx: &'a Cx,
        handoff: FinalTaskSupervisorHandoff,
    ) -> FinalTaskSupervisorFuture<'a> {
        Box::pin(async move {
            match handoff {
                FinalTaskSupervisorHandoff::Initial(mut initial) => {
                    self.wait_for_stage(cx, 1).await?;
                    let status = initial
                        .update_status_message_with_cx(cx, Some("worker entered".to_owned()))
                        .await?;
                    self.receipts.lock().unwrap().push(status);
                    self.wait_for_stage(cx, 2).await?;
                    let waiting = initial
                        .require_input_with_cx(
                            cx,
                            serde_json::from_value(json!({
                                "first": {"method": "roots/list"},
                            }))
                            .unwrap(),
                            None,
                        )
                        .await?;
                    self.receipts.lock().unwrap().push(waiting);
                }
                FinalTaskSupervisorHandoff::Resumed(resumed) => {
                    assert_eq!(
                        serde_json::to_value(resumed.input_responses()).unwrap(),
                        json!({"first": {"roots": []}}),
                    );
                    self.wait_for_stage(cx, 3).await?;
                    let waiting = resumed
                        .require_input_with_cx(
                            cx,
                            serde_json::from_value(json!({
                                "second": {"method": "roots/list"},
                            }))
                            .unwrap(),
                            None,
                        )
                        .await?;
                    self.receipts.lock().unwrap().push(waiting);
                }
            }
            Ok(())
        })
    }
}

fn assert_committed_clock_snapshot(
    store: &InMemoryFinalTaskStore,
    emitted: &Mutex<Vec<FinalTask>>,
    task: &FinalTask,
    step: usize,
) {
    assert_eq!(task.base().created_at, committed_time(0));
    assert_eq!(task.base().last_updated_at, committed_time(step));
    let expected = serde_json::to_value(task).unwrap();
    let stored = store.get_task(&task.base().task_id).unwrap().unwrap();
    assert_eq!(serde_json::to_value(stored).unwrap(), expected);
    assert_eq!(
        serde_json::to_value(
            store
                .latest_notification(&task.base().task_id)
                .unwrap()
                .params
                .task,
        )
        .unwrap(),
        expected,
        "the stored notification must describe its committed Task",
    );
    assert_eq!(
        serde_json::to_value(emitted.lock().unwrap().last().unwrap()).unwrap(),
        expected,
        "application publication must use the store's timestamps",
    );
}

async fn assert_wire_clock_snapshot(
    cx: &Cx,
    client: &mut AsyncStdioClient,
    observation: &mut MemorySubscriptionExecution,
    task: &FinalTask,
    step: usize,
) {
    loop {
        let Some(MemorySubscriptionEvent::Task(notification)) = client
            .next_subscription_event(cx, &McpRequestCancellation::new(), observation)
            .await
            .unwrap()
        else {
            panic!("the live Task subscription must retain its committed event");
        };
        assert_eq!(notification.params.task.base().task_id, task.base().task_id);
        if notification.params.task.base().last_updated_at == committed_time(step) {
            assert_eq!(
                serde_json::to_value(notification.params.task).unwrap(),
                serde_json::to_value(task).unwrap(),
                "wire publication and tasks/get must describe one committed snapshot",
            );
            break;
        }
        assert!(
            (0..step).any(|earlier| {
                notification.params.task.base().last_updated_at == committed_time(earlier)
            }),
            "only an earlier committed event may precede the current snapshot",
        );
    }
}

#[test]
fn public_native_task_timestamps_follow_store_commits_through_inputs_and_cancellation() {
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                // These UTC samples deliberately differ from the runtime's wall
                // clock. Execution and retention still use their monotonic clock.
                let wall = Arc::new(Mutex::new(Some(committed_time(0))));
                let sampled_wall = Arc::clone(&wall);
                let store = Arc::new(
                    InMemoryFinalTaskStore::new(4)
                        .unwrap()
                        .with_wall_clock(Arc::new(move || {
                            sampled_wall.lock().unwrap().clone().ok_or_else(|| {
                                McpError::internal_error("test storage clock unavailable")
                            })
                        }))
                        .unwrap(),
                );
                let emitted = Arc::new(Mutex::new(Vec::new()));
                let observer = Arc::clone(&emitted);
                let tasks = FinalTaskRuntime::new(
                    store.clone(),
                    FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
                    Arc::new(move |notification| {
                        observer.lock().unwrap().push(notification.params.task);
                    }),
                );
                let stage = Arc::new(AtomicUsize::new(0));
                let receipts = Arc::new(Mutex::new(Vec::new()));
                let server = modern::ServerBuilder::new("store-clock-peer", "1")
                    .tool(SubmittedBackground)
                    .final_tasks(tasks.clone())
                    .unwrap()
                    .task_supervisor(Arc::new(ClockedTaskSupervisor {
                        stage: Arc::clone(&stage),
                        receipts: Arc::clone(&receipts),
                    }))
                    .build();
                let (server_input, client_output) = create_native_pipe(&cx).unwrap();
                let (client_input, server_output) = create_native_pipe(&cx).unwrap();
                let mut serving = cx
                    .spawn(move |server_cx| async move {
                        server
                            .serve_stdio_io(&server_cx, server_input, server_output)
                            .await
                    })
                    .unwrap();
                let mut client = AsyncStdioClient::builder(ClientInfo {
                    name: "store-clock-consumer".to_owned(),
                    version: "1".to_owned(),
                })
                .capabilities(serde_json::from_value(json!({"roots": {}})).unwrap())
                .with_tasks()
                .connect_stdio_io(&cx, client_input, client_output)
                .await
                .unwrap();
                let cancellation = McpRequestCancellation::new();
                let FinalToolCallOutcome::Task(created) = client
                    .call_tool_final_outcome(
                        &cx,
                        &cancellation,
                        "submitted_background",
                        json!({"label": "committed storage time"}),
                    )
                    .await
                    .unwrap()
                else {
                    panic!("the real tool must create a supervised Task");
                };
                let task_id = created.task.base().task_id.clone();
                assert_committed_clock_snapshot(&store, &emitted, &created.task, 0);
                let original = store.get_task_snapshot(&task_id).unwrap().unwrap();
                let filter: SubscriptionFilter = serde_json::from_value(json!({
                    "taskIds": [task_id.as_str()],
                }))
                .unwrap();
                let mut observation = client.subscribe(&cx, &cancellation, filter).await.unwrap();
                assert!(matches!(
                    client
                        .next_subscription_event(&cx, &cancellation, &mut observation)
                        .await
                        .unwrap(),
                    Some(MemorySubscriptionEvent::Acknowledged { .. }),
                ));

                for step in 1..=2 {
                    *wall.lock().unwrap() = Some(committed_time(step));
                    stage.store(step, Ordering::Release);
                    while receipts.lock().unwrap().len() < step {
                        asupersync::runtime::yield_now().await;
                    }
                    let task = receipts.lock().unwrap()[step - 1].clone();
                    assert_committed_clock_snapshot(&store, &emitted, &task, step);
                    assert_wire_clock_snapshot(&cx, &mut client, &mut observation, &task, step)
                        .await;
                }
                let waiting = client
                    .get_task_final(&cx, &cancellation, task_id.clone())
                    .await
                    .unwrap()
                    .task;
                assert!(matches!(waiting, FinalTask::InputRequired { .. }));
                *wall.lock().unwrap() = Some(committed_time(3));
                client
                    .update_task_final(
                        &cx,
                        &cancellation,
                        &waiting,
                        serde_json::from_value(json!({"first": {"roots": []}})).unwrap(),
                    )
                    .await
                    .unwrap();
                let working = client
                    .get_task_final(&cx, &cancellation, task_id.clone())
                    .await
                    .unwrap()
                    .task;
                assert!(matches!(working, FinalTask::Working(_)));
                assert_committed_clock_snapshot(&store, &emitted, &working, 3);
                assert_wire_clock_snapshot(&cx, &mut client, &mut observation, &working, 3).await;

                *wall.lock().unwrap() = Some(committed_time(4));
                stage.store(3, Ordering::Release);
                while receipts.lock().unwrap().len() < 3 {
                    asupersync::runtime::yield_now().await;
                }
                let waiting = receipts.lock().unwrap()[2].clone();
                assert!(matches!(waiting, FinalTask::InputRequired { .. }));
                assert_committed_clock_snapshot(&store, &emitted, &waiting, 4);
                assert_wire_clock_snapshot(&cx, &mut client, &mut observation, &waiting, 4).await;

                *wall.lock().unwrap() = Some(committed_time(5));
                client
                    .cancel_task_final(&cx, &cancellation, task_id.clone())
                    .await
                    .unwrap();
                let cancelled = client
                    .get_task_final(&cx, &cancellation, task_id.clone())
                    .await
                    .unwrap()
                    .task;
                assert!(matches!(cancelled, FinalTask::Cancelled(_)));
                assert_committed_clock_snapshot(&store, &emitted, &cancelled, 5);
                assert_wire_clock_snapshot(&cx, &mut client, &mut observation, &cancelled, 5).await;
                let final_snapshot = store.get_task_snapshot(&task_id).unwrap().unwrap();
                assert_eq!(
                    final_snapshot.creation_generation(),
                    original.creation_generation(),
                );
                assert_eq!(
                    final_snapshot.original_operation(),
                    original.original_operation(),
                );
                assert_eq!(
                    final_snapshot.authenticated_principal(),
                    original.authenticated_principal(),
                );
                client.cancel_subscription(&cx, &mut observation).unwrap();
                assert_eq!(
                    client
                        .next_subscription_event(&cx, &cancellation, &mut observation)
                        .await
                        .unwrap_err()
                        .code,
                    McpErrorCode::RequestCancelled,
                );
                // Synchronize one ordinary request after cancelling the subscription
                // so the server finishes retiring its listen child before pipe EOF.
                client.list_tools(&cx, &cancellation, None).await.unwrap();
                client.close(&cx).unwrap();
                serving.join(&cx).await.unwrap().unwrap();
                assert!(!tasks.is_task_service_ready());
                assert!(cx.checkpoint().is_ok());
            },
        ))
        .await
        .expect("committed Task clocks must remain bounded on the caller runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn public_file_final_task_store_survives_full_server_restart() {
    let dir = std::env::temp_dir().join(format!(
        "fastmcp-public-file-task-store-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 0)
        .build()
        .unwrap();

    let created_task_id: FinalTaskId = runtime.block_on(async {
        let cx = Cx::current().unwrap();
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                let store = Arc::new(FileFinalTaskStore::open(&dir).unwrap());
                let tasks = FinalTaskRuntime::new(
                    store.clone(),
                    FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
                    Arc::new(|_| {}),
                );
                let started = Arc::new(Mutex::new(Vec::new()));
                let server = modern::ServerBuilder::new("durable-peer-1", "1")
                    .tool(SubmittedBackground)
                    .final_tasks(tasks.clone())
                    .unwrap()
                    .task_supervisor(Arc::new(CompleteSubmittedTask(Arc::clone(&started))))
                    .build();
                let (server_input, client_output) = create_native_pipe(&cx).unwrap();
                let (client_input, server_output) = create_native_pipe(&cx).unwrap();
                let mut serving = cx
                    .spawn(move |server_cx| async move {
                        server
                            .serve_stdio_io(&server_cx, server_input, server_output)
                            .await
                    })
                    .unwrap();
                let mut client = AsyncStdioClient::builder(ClientInfo {
                    name: "durable-consumer-1".to_owned(),
                    version: "1".to_owned(),
                })
                .with_tasks()
                .connect_stdio_io(&cx, client_input, client_output)
                .await
                .unwrap();
                let live = McpRequestCancellation::new();
                let FinalToolCallOutcome::Task(created) = client
                    .call_tool_final_outcome(
                        &cx,
                        &live,
                        "submitted_background",
                        json!({"label": "survives-restart"}),
                    )
                    .await
                    .unwrap()
                else {
                    panic!("submitted_background must create a Task");
                };
                let task_id = created.task.base().task_id.clone();
                loop {
                    if matches!(
                        tasks.get_task(&task_id).unwrap().task,
                        FinalTask::Completed { .. }
                    ) {
                        break;
                    }
                    asupersync::runtime::yield_now().await;
                }
                client.close(&cx).unwrap();
                serving.join(&cx).await.unwrap().unwrap();
                task_id
            },
        ))
        .await
        .expect("server #1 must complete cleanly")
    });

    // Server #1 and store #1 are completely dropped. Reopen fresh store #2.
    // The result and original name survive, but their old registration does
    // not authorize the new process. Prove refusal on the real wire, then the
    // positive path after the embedding explicitly reviews this exact Task.
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        Box::pin(asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(8),
            async {
                let reopened = Arc::new(FileFinalTaskStore::open(&dir).unwrap());
                assert_eq!(
                    reopened
                        .persisted_original_operation_tool_name(&created_task_id)
                        .unwrap()
                        .as_deref(),
                    Some("submitted_background")
                );
                let tasks = FinalTaskRuntime::new(
                    reopened.clone(),
                    FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
                    Arc::new(|_| {}),
                );
                for reauthorize in [false, true] {
                    let server = modern::ServerBuilder::new("durable-peer-2", "1")
                        .tool(SubmittedBackground)
                        .final_tasks(tasks.clone())
                        .unwrap()
                        .build();
                    if reauthorize {
                        let reviewed = reopened
                            .get_task_snapshot(&created_task_id)
                            .unwrap()
                            .unwrap();
                        let rebound = server
                            .reauthorize_file_task(&reopened, &reviewed)
                            .unwrap()
                            .expect("exact reviewed Task is reauthorized");
                        assert!(rebound.generation() > reviewed.generation());
                        assert_eq!(
                            rebound.creation_generation(),
                            reviewed.creation_generation()
                        );
                    }
                    let (server_input, client_output) = create_native_pipe(&cx).unwrap();
                    let (client_input, server_output) = create_native_pipe(&cx).unwrap();
                    let mut serving = cx
                        .spawn(move |server_cx| async move {
                            server
                                .serve_stdio_io(&server_cx, server_input, server_output)
                                .await
                        })
                        .unwrap();
                    let mut client = AsyncStdioClient::builder(ClientInfo {
                        name: "durable-consumer-2".to_owned(),
                        version: "1".to_owned(),
                    })
                    .with_tasks()
                    .connect_stdio_io(&cx, client_input, client_output)
                    .await
                    .unwrap();
                    let live = McpRequestCancellation::new();
                    let response = client
                        .get_task_final(&cx, &live, created_task_id.clone())
                        .await;
                    if reauthorize {
                        let fetched = response.unwrap();
                        assert!(matches!(fetched.task, FinalTask::Completed { .. }));
                        assert!(
                            serde_json::to_string(&fetched.task)
                                .unwrap()
                                .contains("survives-restart")
                        );
                    } else {
                        let denied = response.unwrap_err();
                        assert_eq!(denied.code, McpErrorCode::InvalidParams);
                        assert_eq!(denied.message, "Task not found");
                    }
                    client.close(&cx).unwrap();
                    serving.join(&cx).await.unwrap().unwrap();
                }
            },
        ))
        .await
        .expect("server #2 must serve persisted task after restart");
    });

    // Planted negative: tampering with state.v1.json refuses reopening.
    let state_file = dir.join("state.v1.json");
    let raw = std::fs::read_to_string(&state_file).unwrap();
    std::fs::write(
        &state_file,
        raw.replacen("survives-restart", "forged!!-restart", 1),
    )
    .unwrap();
    assert!(
        FileFinalTaskStore::open(&dir).is_err(),
        "tampered durable task state must fail SHA-256 verification on restart"
    );

    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    let _ = std::fs::remove_dir_all(&dir);
}

// Use the same provider, subject, tool and access policy in both cases. Only
// the verified session owner changes. Execution grants are independent of RPCs.
#[derive(Clone, Copy)]
struct RestartOwner(u8);

impl RestartOwner {
    fn auth(self) -> AuthContext {
        AuthContext::with_subject("restart-test")
            .with_session_owner(Sha256Digest::from_bytes([self.0; 32]))
    }
}

const OWNER: RestartOwner = RestartOwner(31);
const WRITER_ROOT: &str = "FASTMCP_TASK_WRITER_ROOT";

impl AuthProvider for RestartOwner {
    fn authenticate(&self, _: &McpContext, _: AuthRequest<'_>) -> McpResult<AuthContext> {
        Ok(self.auth())
    }
}

impl TaskAccessAuthorizer for RestartOwner {
    fn authorize(
        &self,
        _: &McpContext,
        _: TaskAccessAction,
        operation: &FinalTaskOperation,
    ) -> McpResult<()> {
        assert_eq!(operation.tool_name(), "submitted_background");
        Ok(())
    }
}

impl TaskExecutionAuthorizer for RestartOwner {
    fn authorize(&self, metadata: &FinalTaskAccessMetadata) -> McpResult<()> {
        if metadata.authenticated_principal()
            == Some(FinalTaskAccessMetadata::principal_for_auth(&self.auth())?)
            && metadata
                .original_operation()
                .is_some_and(|op| op.tool_name() == "submitted_background")
        {
            return Ok(());
        }
        Err(McpError::invalid_request("unapproved restart owner"))
    }
}

struct HoldUntilExit(AtomicUsize);

impl ApplicationTaskSupervisor for HoldUntilExit {
    fn resume<'a>(
        &'a self,
        _: &'a Cx,
        handoff: FinalTaskSupervisorHandoff,
    ) -> FinalTaskSupervisorFuture<'a> {
        Box::pin(async move {
            assert!(matches!(handoff, FinalTaskSupervisorHandoff::Initial(_)));
            self.0.fetch_add(1, Ordering::Release);
            std::future::pending::<()>().await;
            drop(handoff);
            Ok(())
        })
    }
}

fn restart_store(dir: &Path, base: Instant, elapsed_ms: u64) -> Arc<FileFinalTaskStore> {
    let config = FileFinalTaskStoreConfig {
        max_tasks_per_owner: Some(2),
        max_payload_bytes_per_owner: Some(1_048_576),
        ..FileFinalTaskStoreConfig::default()
    };
    Arc::new(
        FileFinalTaskStore::open_with_clocks(
            dir,
            config,
            Arc::new(move || base),
            Arc::new(move || Ok(committed_time((elapsed_ms / 1_000) as usize))),
            Arc::new(move || Ok(1_000 + elapsed_ms)),
        )
        .unwrap(),
    )
}

fn restart_builder(store: &Arc<FileFinalTaskStore>, owner: RestartOwner) -> modern::ServerBuilder {
    let tasks = FinalTaskRuntime::new(
        store.clone(),
        FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
        Arc::new(|_| {}),
    );
    modern::ServerBuilder::new("restart", "1")
        .tool(SubmittedBackground)
        .auth_provider(owner)
        .final_tasks(tasks)
        .unwrap()
        .task_access_authorizer(Arc::new(OWNER))
        .task_execution_authorizer(Arc::new(OWNER))
}

async fn write_acknowledged_tasks(cx: &Cx, root: &Path) {
    let dir = root.join("store");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let store = restart_store(&dir, Instant::now(), 0);
    let hold = Arc::new(HoldUntilExit(AtomicUsize::new(0)));
    let server = restart_builder(&store, OWNER)
        .task_supervisor(hold.clone())
        .task_concurrency(2)
        .build();
    let (input, tx) = create_native_pipe(cx).unwrap();
    let (rx, output) = create_native_pipe(cx).unwrap();
    let _serving = cx
        .spawn(move |child| async move { server.serve_stdio_io(&child, input, output).await })
        .unwrap();
    let mut client = AsyncStdioClient::builder(ClientInfo {
        name: "writer".to_owned(),
        version: "1".to_owned(),
    })
    .with_tasks()
    .connect_stdio_io(cx, rx, tx)
    .await
    .unwrap();
    let mut ids = Vec::new();
    for label in ["resume", "cancel"] {
        let outcome = client
            .call_tool_final_outcome(
                cx,
                &McpRequestCancellation::new(),
                "submitted_background",
                json!({"label":label}),
            )
            .await
            .unwrap();
        if let FinalToolCallOutcome::Task(created) = outcome {
            ids.push(created.task.base().task_id.clone());
        }
    }
    assert_eq!(ids.len(), 2);
    while hold.0.load(Ordering::Acquire) < 2 {
        asupersync::runtime::yield_now().await;
    }
    // No yield separates the cancellation commit, acknowledgement and exit.
    // Both elected workers and the directory lock remain live until death.
    store.request_cancellation(&ids[1]).unwrap();
    let mut acknowledged = Vec::new();
    for id in ids {
        let task = store.get_task_snapshot(&id).unwrap().unwrap();
        assert!(matches!(task.task(), FinalTask::Working(_)));
        acknowledged.push((id.as_str().to_owned(), task.generation()));
    }
    let mut receipt = File::create_new(root.join("ack")).unwrap();
    serde_json::to_writer(&mut receipt, &(env!("CARGO_PKG_NAME"), acknowledged)).unwrap();
    receipt.sync_all().unwrap();
    std::process::exit(74);
}

fn restart_digest(path: &Path) -> String {
    let mut file = File::open(path).unwrap();
    let mut hash = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let n = file.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let mut hex = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestartStep {
    PendingReview,
    Read,
    Execute,
}

async fn check_restart_access(
    cx: &Cx,
    store: &Arc<FileFinalTaskStore>,
    id: &FinalTaskId,
    owner: RestartOwner,
    step: RestartStep,
    effects: &Arc<Mutex<Vec<FinalTaskId>>>,
    path: &Path,
) {
    let mut builder = restart_builder(store, owner);
    // Exercise background recovery before review. After review, isolate
    // request authority from autonomous work by probing both owners on an
    // idle server. Only the approved embedding then starts execution.
    let execute = step == RestartStep::Execute;
    if step != RestartStep::Read {
        builder = builder.task_supervisor(Arc::new(CompleteSubmittedTask(Arc::clone(effects))));
    }
    let server = builder.build();
    if step != RestartStep::PendingReview {
        let snapshot = store.get_task_snapshot(id).unwrap().unwrap();
        let rebound = server
            .reauthorize_file_task(store, &snapshot)
            .unwrap()
            .unwrap();
        assert!(rebound.generation() > snapshot.generation());
        assert_eq!(
            rebound.creation_generation(),
            snapshot.creation_generation()
        );
        assert!(
            server
                .reauthorize_file_task(store, &snapshot)
                .unwrap()
                .is_none()
        );
    }
    let before = std::fs::read(path).unwrap();
    let (input, tx) = create_native_pipe(cx).unwrap();
    let (rx, output) = create_native_pipe(cx).unwrap();
    let mut serving = cx
        .spawn(move |child| async move { server.serve_stdio_io(&child, input, output).await })
        .unwrap();
    let mut client = AsyncStdioClient::builder(ClientInfo {
        name: "reader".to_owned(),
        version: "1".to_owned(),
    })
    .with_tasks()
    .connect_stdio_io(cx, rx, tx)
    .await
    .unwrap();
    let live = McpRequestCancellation::new();
    if execute {
        loop {
            let fetched = client.get_task_final(cx, &live, id.clone()).await.unwrap();
            if let FinalTask::Completed { result, .. } = fetched.task {
                let value = serde_json::to_value(result).unwrap();
                assert_eq!(value["content"][0]["text"], "resume");
                break;
            }
            asupersync::runtime::yield_now().await;
        }
    } else if step == RestartStep::Read && owner.0 == OWNER.0 {
        let fetched = client.get_task_final(cx, &live, id.clone()).await.unwrap();
        assert!(matches!(fetched.task, FinalTask::Working(_)));
    } else {
        let denied = client
            .get_task_final(cx, &live, id.clone())
            .await
            .unwrap_err();
        assert_eq!(denied.code, McpErrorCode::InvalidParams);
        assert_eq!(denied.message, "Task not found");
        let denied = client
            .cancel_task_final(cx, &live, id.clone())
            .await
            .unwrap_err();
        assert_eq!(denied.code, McpErrorCode::InvalidParams);
        assert_eq!(denied.message, "Task not found");
    }
    client.close(cx).unwrap();
    serving.join(cx).await.unwrap().unwrap();
    if execute {
        assert_eq!(effects.lock().unwrap().as_slice(), std::slice::from_ref(id));
    } else {
        assert!(effects.lock().unwrap().is_empty());
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
}

fn run_exit_writer(root: &Path) -> std::io::Result<()> {
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "process_exit_recovery_preserves_acknowledged_work",
        ])
        .env(WRITER_ROOT, root)
        .stdin(std::process::Stdio::null())
        .stdout(File::create_new(root.join("stdout"))?)
        .stderr(File::create_new(root.join("stderr"))?)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait()? {
            assert_eq!(
                status.code(),
                Some(74),
                "writer failed in {}",
                root.display()
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("writer timed out in {}", root.display()),
            ));
        }
        std::thread::yield_now();
    }
}

async fn read_after_exit(cx: &Cx, root: &Path, package: &str, owner: RestartOwner) {
    let (source, [(resume, old), (cancel, cancelled)]): (String, [(String, u64); 2]) =
        serde_json::from_reader(File::open(root.join("ack")).unwrap()).unwrap();
    assert_eq!(source, package);
    let id = FinalTaskId::parse(resume).unwrap();
    let other = FinalTaskId::parse(cancel).unwrap();
    assert_ne!(id, other);
    let dir = root.join("store");
    let path = dir.join("state.v1.json");
    let digest = restart_digest(&path);
    let start = Instant::now();
    let store = restart_store(&dir, start, 7_000);
    assert!(FileFinalTaskStore::open(&dir).is_err());
    assert_eq!(store.task_count(), 2);
    let saved = store.get_task_snapshot(&id).unwrap().unwrap();
    assert_eq!(saved.creation_generation(), old);
    assert!(saved.generation() > old);
    assert_eq!(
        saved.authenticated_principal(),
        Some(FinalTaskAccessMetadata::principal_for_auth(&OWNER.auth()).unwrap()),
    );
    assert!(
        store
            .task_retention_deadline_if_current(&id, old)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .task_retention_deadline_if_current(&id, saved.generation())
            .unwrap(),
        Some(FinalTaskRetentionDeadline::Finite(
            start + Duration::from_secs(53)
        )),
    );
    let budget = store
        .task_execution_budget_if_current(&saved)
        .unwrap()
        .unwrap();
    assert_eq!(budget.attempts(), 1);
    assert_eq!(budget.total_deadline(), start + Duration::from_secs(86_393));
    let retired = store.get_task_snapshot(&other).unwrap().unwrap();
    assert!(retired.generation() > cancelled);
    assert!(matches!(retired.task(), FinalTask::Cancelled(_)));
    assert!(matches!(
        store.latest_notification(&other).unwrap().params.task,
        FinalTask::Cancelled(_)
    ));
    assert!(!store.is_cancellation_requested(&other).unwrap());

    let effects = Arc::new(Mutex::new(Vec::new()));
    for step in [
        RestartStep::PendingReview,
        RestartStep::Read,
        RestartStep::Execute,
    ] {
        if step == RestartStep::Execute && owner.0 != OWNER.0 {
            break;
        }
        Box::pin(check_restart_access(
            cx, &store, &id, owner, step, &effects, &path,
        ))
        .await;
    }
    let count = effects.lock().unwrap().len();
    assert_eq!(count, usize::from(owner.0 == OWNER.0));
    let settled = store.get_task_snapshot(&id).unwrap().unwrap();
    let charge = store.retained_payload_bytes();
    drop(store);
    let reopened = restart_store(&dir, start, 7_000);
    assert_eq!(reopened.retained_payload_bytes(), charge);
    assert_eq!(
        reopened
            .get_task_snapshot(&id)
            .unwrap()
            .unwrap()
            .generation(),
        settled.generation()
    );
    assert_eq!(
        reopened.next_initial_work_snapshot().unwrap().is_some(),
        count == 0
    );
    eprintln!(
        "checkpoint=ack writer={package} snapshot={digest} wall_ms=8000 elapsed_ms=7000 ttl_left_ms=53000 generation={old}->{} effects={count}",
        settled.generation(),
    );
}

fn process_exit_recovery(owner: RestartOwner) -> std::io::Result<()> {
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    if let Some(root) = std::env::var_os(WRITER_ROOT) {
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(12),
                Box::pin(write_acknowledged_tasks(&cx, Path::new(&root))),
            )
            .await
            .expect("writer must reach both elected handoffs");
        });
        return Err(std::io::Error::other("writer returned without abrupt exit"));
    }
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let archive = std::env::var_os("FASTMCP_V015_TASK_FIXTURE").map(std::path::PathBuf::from);
    let package = env!("CARGO_PKG_NAME");
    let hash = restart_digest(&std::env::current_exe()?);
    eprintln!(
        "seed={seed} target={}-{} features=tasks package={package} sha256={hash}",
        std::env::consts::ARCH,
        std::env::consts::OS,
    );
    // The locked consumer runs the positive writer once. The current tests
    // read identical copies for both principals. Never open a caller-supplied
    // directory as a store or execute a path from the environment.
    if package == "task-writer-v015" {
        let root = archive.expect("standalone writer needs a fresh FASTMCP_V015_TASK_FIXTURE");
        std::fs::DirBuilder::new().mode(0o700).create(&root)?;
        run_exit_writer(&root)?;
        eprintln!(
            "snapshot={}",
            restart_digest(&root.join("store/state.v1.json"))
        );
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        return Ok(());
    }
    let scratch = std::env::temp_dir().join(format!("fastmcp-exit-{}-{seed}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
    let mut writers = vec![("fastmcp-rust", scratch.join("current"))];
    if let Some(source) = archive {
        let copy = scratch.join("published");
        std::fs::DirBuilder::new().mode(0o700).create(&copy)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(copy.join("store"))?;
        for name in ["ack", "store/state.v1.json"] {
            assert!(std::fs::symlink_metadata(source.join(name))?.is_file());
            let mut input = File::open(source.join(name))?.take(1_048_577);
            let mut output = File::create_new(copy.join(name))?;
            assert!(std::io::copy(&mut input, &mut output)? <= 1_048_576);
        }
        writers.push(("task-writer-v015", copy));
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(scratch.join("current"))?;
    run_exit_writer(&scratch.join("current"))?;
    for (package, root) in writers {
        eprintln!("checkpoint=reader root={} writer={package}", root.display());
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(12),
                Box::pin(read_after_exit(&cx, &root, package, owner)),
            )
            .await
            .expect("reader must finish restart checks");
        });
    }
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    Ok(())
}

#[test]
fn process_exit_recovery_preserves_acknowledged_work() -> std::io::Result<()> {
    process_exit_recovery(OWNER)
}

#[test]
fn process_exit_recovery_denies_stale_principal() -> std::io::Result<()> {
    process_exit_recovery(RestartOwner(32))
}
