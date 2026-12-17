use super::*;

fn cancellation_policy() -> FinalTaskDrivePolicy {
    FinalTaskDrivePolicy::new(
        FinalTaskWaitPolicy::new(Duration::from_secs(2), 4, Duration::from_secs(1)).unwrap(),
        4,
        8,
        64 * 1024,
        64 * 1024,
    )
    .unwrap()
}

fn check_native_cancellation(mode: &'static str) {
    let remote = mode != "local";
    let acknowledged = mode == "acknowledged";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let target = format!("http://{}/mcp", listener.local_addr().unwrap());
    let initial = task("working", Some(5000));
    let expected = serde_json::to_vec(&snapshot(&initial)).unwrap();
    let peer = std::thread::spawn(move || {
        let mut discover = accept(&listener);
        assert_eq!(read(&mut discover)["method"], "server/discover");
        write(&mut discover, &discovery()).unwrap();
        drop(discover);
        let mut attach = accept(&listener);
        let request = read(&mut attach);
        assert_eq!(request["id"], 2);
        assert_eq!(request["method"], "tasks/get");
        write(&mut attach, &response(2, initial)).unwrap();
        drop(attach);

        if remote {
            let mut cancel = accept(&listener);
            let request = read(&mut cancel);
            assert_eq!(request["id"], 3);
            assert_eq!(request["method"], "tasks/cancel");
            assert_eq!(request["params"]["taskId"], "wait-task");
            assert!(request["params"].get("inputResponses").is_none());
            if acknowledged {
                write(
                    &mut cancel,
                    &json!({"jsonrpc":"2.0","id":3,"result":{"resultType":"complete"}}),
                )
                .unwrap();
            }
            // A closed response after receiving the mutation is not permission
            // for the high-level owner to repeat it.
            drop(cancel);

            let mut reconcile = accept(&listener);
            let request = read(&mut reconcile);
            assert_eq!(request["id"], 4);
            assert_eq!(request["method"], "tasks/get");
            write(&mut reconcile, &response(4, task("cancelled", None))).unwrap();
            drop(reconcile);
        }

        let next_id = if remote { 5 } else { 3 };
        let mut sibling = accept(&listener);
        let request = read(&mut sibling);
        assert_eq!(request["id"], next_id);
        assert_eq!(
            request["method"], "tools/list",
            "stopped driving must not open a subscription, poll, update, or cancel again",
        );
        write(
            &mut sibling,
            &json!({"jsonrpc":"2.0","id":next_id,
                "result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}}),
        )
        .unwrap();
    });

    RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = HttpClient::connect(
                &cx,
                plan(&target),
                ClientInfo {
                    name: "task-cancellation-client".to_owned(),
                    version: "1".to_owned(),
                },
                ClientCapabilities::default(),
            )
            .await
            .unwrap();
            let handle = client
                .attach_final_task(&cx, FinalTaskId::parse("wait-task").unwrap())
                .await
                .unwrap();
            let mut driver = handle.into_driver(cancellation_policy());
            let control = driver.cancellation_handle();
            let local = McpRequestCancellation::new();
            let signal = control.clone();
            let local_signal = local.clone();
            let trigger = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(25));
                if remote {
                    signal.request();
                } else {
                    local_signal.cancel();
                }
            });

            let outcome = driver.drive(&cx, &mut client, &local).await;
            trigger.join().unwrap();
            if acknowledged {
                assert_eq!(
                    outcome.unwrap(),
                    FinalTaskWaitOutcome::CancellationRequested
                );
                assert_eq!(control.state(), FinalTaskCancellationState::Acknowledged);
            } else if remote {
                assert!(outcome.is_err());
                assert_eq!(control.state(), FinalTaskCancellationState::Unconfirmed);
            } else {
                assert_eq!(outcome.unwrap(), FinalTaskWaitOutcome::ObservationCancelled);
                assert_eq!(control.state(), FinalTaskCancellationState::Ready);
                assert!(!control.is_requested());
            }
            assert_eq!(serde_json::to_vec(driver.task()).unwrap(), expected);
            assert!(matches!(driver.task(), FinalTask::Working(_)));
            assert!(cx.checkpoint().is_ok());

            if remote {
                control.request();
                let live = McpRequestCancellation::new();
                assert_eq!(
                    driver.drive(&cx, &mut client, &live).await.unwrap(),
                    if acknowledged {
                        FinalTaskWaitOutcome::CancellationRequested
                    } else {
                        FinalTaskWaitOutcome::CancellationUnconfirmed
                    },
                );
                // The same owner stops, but explicit read-only reconciliation
                // through its retained handle is still available.
                let mut handle = driver.into_handle();
                handle.poll(&cx, &mut client).await.unwrap();
                assert!(matches!(handle.task(), FinalTask::Cancelled(_)));
            }
            client.list_tools(&cx, None).await.unwrap();
        });
    peer.join().unwrap();
}

#[test]
fn native_http_task_driver_remote_cancel_retains_ack_and_stops_automatic_work() {
    check_native_cancellation("acknowledged");
}

#[test]
fn native_http_task_driver_local_cancel_never_sends_remote_mutation() {
    check_native_cancellation("local");
}

#[test]
fn native_http_task_driver_lost_cancel_ack_is_latched_without_replay() {
    check_native_cancellation("unknown");
}
