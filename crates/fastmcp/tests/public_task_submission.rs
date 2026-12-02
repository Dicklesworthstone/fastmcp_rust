//! Owned Task submission and uncertain response delivery through real native pipes.

#![cfg(all(unix, feature = "tasks"))]
#![recursion_limit = "512"]
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
use fastmcp_rust::{
    ApplicationTaskSupervisor, AsyncStdioClient, ClientInfo, Cx, FinalTask,
    FinalTaskCallToolResult, FinalTaskId, FinalTaskRuntime, FinalTaskRuntimeConfig,
    FinalTaskSubmissionError, FinalTaskSubmissionEvent, FinalTaskSubmissionState,
    FinalTaskSupervisorFuture, FinalTaskSupervisorHandoff, FinalTaskWorkDescriptor,
    FinalToolCallOutcome, FinalToolOutcome, McpContext, McpRequestCancellation, McpResult,
    create_native_pipe, json, modern, tool,
};

#[tool(tasks)]
async fn submitted_background(ctx: &McpContext, label: String) -> McpResult<FinalToolOutcome> {
    ctx.checkpoint()?;
    Ok(FinalToolOutcome::CreateTask {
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
        asupersync::time::timeout(cx.now(), Duration::from_secs(8), async {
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
                                assert_eq!(submission.state(), FinalTaskSubmissionState::Resolved);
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
        })
        .await
        .expect("Task submission must stay on the caller's bounded runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}
