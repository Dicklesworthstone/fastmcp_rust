//! Explicit Task controls on the command's memory-only managed OAuth session.

use asupersync::Cx;
use fastmcp_client::ClientProtocolPlan;
use fastmcp_core::{McpError, McpResult};
use fastmcp_protocol::FinalTaskId;

use crate::{CliProtocolPolicy, TaskAction, TaskCommandBudget, TaskConnection};

#[cfg(unix)]
use fastmcp_client::http_auth::managed::client::{
    ManagedHttpClient, ManagedTaskWatchEvent, ManagedTaskWatchOutcome,
};

fn protocol_plan(connection: &TaskConnection) -> McpResult<ClientProtocolPlan> {
    if connection.server.is_some()
        || connection.websocket_url.is_some()
        || connection.bearer_token_file.is_some()
        || !connection.server_arg.is_empty()
    {
        return Err(McpError::invalid_params(
            "OAuth Task commands require one explicit HTTPS endpoint without bearer files or subprocess arguments",
        ));
    }
    let plan = crate::http_inspect_protocol_plan(
        connection.http_url.as_deref(),
        None,
        None,
        CliProtocolPolicy::ModernOnly,
    )?;
    connection.oauth.discovery_plan(&plan)?;
    Ok(plan)
}

/// Reject incompatible authority, operation and platform choices before
/// opening an input file, terminal, login callback or MCP connection.
pub(crate) fn validate(connection: &TaskConnection, action: &TaskAction) -> McpResult<()> {
    if !connection.oauth.enabled() {
        return Ok(());
    }
    protocol_plan(connection)?;
    if let TaskAction::Watch { max_events, .. } = action {
        if !(1..=10_000).contains(max_events) {
            return Err(McpError::invalid_params(
                "Task watch requires 1-10000 changed snapshots",
            ));
        }
    }
    if let TaskAction::Update {
        input_file,
        interactive_input,
        ..
    } = action
    {
        if input_file.is_some() == *interactive_input {
            return Err(McpError::invalid_params(
                "Task update requires exactly one of --input-file or --interactive",
            ));
        }
    }
    if !cfg!(unix) {
        return Err(super::platform_unavailable());
    }
    Ok(())
}

pub(crate) async fn run(
    cx: &Cx,
    connection: &TaskConnection,
    action: &TaskAction,
    task_id: FinalTaskId,
    budget: TaskCommandBudget,
) -> McpResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (cx, connection, action, task_id, budget);
        Err(super::platform_unavailable())
    }
    #[cfg(unix)]
    {
        use crate::{CallTaskMode, OperationBudget, TaskOutput};
        use fastmcp_core::McpRequestCancellation;

        let plan = protocol_plan(connection)?;
        let inputs = match action {
            TaskAction::Update {
                input_file: Some(path),
                ..
            } => Some(crate::read_task_inputs(path)?),
            _ => None,
        };
        let method = match action {
            TaskAction::Get { .. } | TaskAction::Watch { .. } => "tasks/get",
            TaskAction::Update { .. } => "tasks/update",
            TaskAction::Cancel { .. } => "tasks/cancel",
        };
        let operation = serde_json::json!({"method": method, "taskId": task_id.as_str()});
        let mut authorized = super::Connection::open(
            cx,
            &connection.oauth,
            plan,
            OperationBudget {
                deadline: budget.deadline,
            },
            CallTaskMode::Wait,
            Some(operation),
        )
        .await?;
        let output = TaskOutput::new(connection, budget);
        let cancellation = McpRequestCancellation::new();
        if matches!(
            action,
            TaskAction::Update {
                interactive_input: true,
                ..
            }
        ) {
            return authorized
                .terminal
                .task_update_with_managed_http(
                    cx,
                    &mut authorized.client,
                    &cancellation,
                    &output,
                    budget,
                    task_id,
                )
                .await;
        }
        let client = &mut authorized.client;
        let operation = async {
            budget.remaining()?;
            if matches!(action, TaskAction::Cancel { .. }) {
                let result = client
                    .cancel_task_final_with_cancellation(cx, &cancellation, task_id)
                    .await
                    .map_err(super::managed_error)?;
                return output.write_event(cx, "cancellation-acknowledged", &result);
            }
            if let TaskAction::Watch {
                poll: false,
                max_events,
                ..
            } = action
            {
                return watch_live(
                    cx,
                    client,
                    &output,
                    budget,
                    task_id,
                    *max_events,
                    &cancellation,
                )
                .await;
            }
            let task = client
                .get_task_final_with_cancellation(cx, &cancellation, task_id.clone())
                .await
                .map_err(super::managed_error)?
                .task;
            match action {
                TaskAction::Get { .. } => output.write_event(cx, "snapshot", &task),
                TaskAction::Update { .. } => {
                    let inputs = inputs
                        .ok_or_else(|| McpError::invalid_params("missing input responses"))?;
                    let mut clock = crate::task_poll::WatchClock::new(budget);
                    let result = clock
                        .until(
                            cx,
                            &task,
                            client.update_task_final_with_cancellation(
                                cx,
                                &cancellation,
                                &task,
                                inputs,
                            ),
                        )
                        .await?
                        .map_err(super::managed_error)?;
                    output.write_event(cx, "update-acknowledged", &result)
                }
                TaskAction::Watch { max_events, .. } => {
                    crate::task_poll::watch(
                        cx,
                        &output,
                        budget,
                        &task_id,
                        task,
                        *max_events,
                        ManagedPollRead {
                            cx,
                            client,
                            cancellation: &cancellation,
                            task_id: task_id.clone(),
                        },
                    )
                    .await
                }
                TaskAction::Cancel { .. } => {
                    unreachable!("cancel returned without reading a snapshot")
                }
            }
        };
        authorized.terminal.wait(cx, &cancellation, operation).await
    }
}

#[cfg(unix)]
struct ManagedPollRead<'a> {
    cx: &'a Cx,
    client: &'a mut ManagedHttpClient,
    cancellation: &'a fastmcp_core::McpRequestCancellation,
    task_id: FinalTaskId,
}

#[cfg(unix)]
impl crate::task_poll::TaskPollRead for ManagedPollRead<'_> {
    fn read<'a>(
        &'a mut self,
        _remaining: std::time::Duration,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = McpResult<fastmcp_protocol::tasks_extension::Task>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.client
                .get_task_final_with_cancellation(self.cx, self.cancellation, self.task_id.clone())
                .await
                .map(|result| result.task)
                .map_err(super::managed_error)
        })
    }
}

#[cfg(unix)]
struct LiveWatch<'a> {
    cx: &'a Cx,
    output: &'a crate::TaskOutput,
    budget: TaskCommandBudget,
    expected: &'a FinalTaskId,
    max_events: u64,
    latest: Option<fastmcp_protocol::tasks_extension::Task>,
    clock: Option<crate::task_poll::WatchClock>,
    last_read: std::time::Instant,
    updates: u64,
    reconnects: u64,
    reconnect_ack_pending: bool,
    finished: bool,
    error: Option<McpError>,
}

#[cfg(unix)]
impl LiveWatch<'_> {
    fn observe(&mut self, event: ManagedTaskWatchEvent<'_>) -> std::ops::ControlFlow<()> {
        match self.admit(event) {
            Ok(false) => std::ops::ControlFlow::Continue(()),
            Ok(true) => {
                self.finished = true;
                std::ops::ControlFlow::Break(())
            }
            Err(error) => {
                self.error = Some(error);
                std::ops::ControlFlow::Break(())
            }
        }
    }

    fn admit(&mut self, event: ManagedTaskWatchEvent<'_>) -> McpResult<bool> {
        match event {
            ManagedTaskWatchEvent::Snapshot(task) => {
                self.last_read = std::time::Instant::now();
                let Some(previous) = self.latest.as_ref() else {
                    self.clock = crate::task_poll::start(
                        self.cx,
                        self.output,
                        self.budget,
                        self.expected,
                        task,
                    )?;
                    self.latest = Some(task.clone());
                    return Ok(self.clock.is_none());
                };
                let clock = self.clock.as_mut().ok_or_else(|| {
                    McpError::internal_error("OAuth Task watch lost its observation clock")
                })?;
                clock.accept(self.cx, previous, task)?;
                let output = clock.output(self.cx, task, self.output)?;
                if self.reconnect_ack_pending {
                    output.write_event(
                        self.cx,
                        "watch-reconnected",
                        &serde_json::json!({"attempt": self.reconnects, "task": task}),
                    )?;
                    self.reconnect_ack_pending = false;
                }
                let finished = crate::reconcile_task_snapshot(
                    self.cx,
                    &output,
                    previous,
                    task,
                    &mut self.updates,
                    self.max_events,
                )?;
                self.latest = Some(task.clone());
                Ok(finished)
            }
            ManagedTaskWatchEvent::Acknowledged(accepted) => {
                crate::validate_task_watch_acknowledgement(accepted, self.expected)?;
                let task = self.latest.as_ref().ok_or_else(|| {
                    McpError::invalid_request(
                        "OAuth Task watch acknowledged before its initial snapshot",
                    )
                })?;
                let clock = self.clock.as_mut().ok_or_else(|| {
                    McpError::internal_error("OAuth Task watch lost its observation clock")
                })?;
                clock.output(self.cx, task, self.output)?.write_event(
                    self.cx,
                    "watch-acknowledged",
                    accepted,
                )?;
                self.reconnect_ack_pending = self.reconnects > 0;
                Ok(false)
            }
        }
    }
}

#[cfg(unix)]
async fn watch_live(
    cx: &Cx,
    client: &mut ManagedHttpClient,
    output: &crate::TaskOutput,
    budget: TaskCommandBudget,
    task_id: FinalTaskId,
    max_events: u64,
    cancellation: &fastmcp_core::McpRequestCancellation,
) -> McpResult<()> {
    let mut state = LiveWatch {
        cx,
        output,
        budget,
        expected: &task_id,
        max_events,
        latest: None,
        clock: None,
        last_read: std::time::Instant::now(),
        updates: 0,
        reconnects: 0,
        reconnect_ack_pending: false,
        finished: false,
        error: None,
    };
    loop {
        let remaining =
            if let (Some(clock), Some(task)) = (state.clock.as_mut(), state.latest.as_ref()) {
                let delay = reconnect_delay(task, state.last_read.elapsed())?;
                if !delay.is_zero() {
                    clock
                        .until(cx, task, crate::wait_for_task_poll_delay(cx, budget, delay))
                        .await??;
                }
                // A reconnect cannot spend more than the previous snapshot's live
                // retention, including renewal/discovery before its first GET.
                // This conservative outer cap remains fixed for that invocation;
                // authoritative TTL extensions can only help a later invocation.
                clock.remaining(cx, task)?
            } else {
                budget.remaining()?
            };
        let result = {
            let mut observer = |event: ManagedTaskWatchEvent<'_>| state.observe(event);
            asupersync::time::timeout(
                cx.now(),
                remaining,
                Box::pin(client.observe_task_final_with_cancellation(
                    cx,
                    cancellation,
                    task_id.clone(),
                    16_384,
                    128 * 1024 * 1024,
                    &mut observer,
                )),
            )
            .await
        };
        if let Some(error) = state.error.take() {
            return Err(error);
        }
        let outcome = result.map_err(|_| McpError::internal_error(
            "OAuth Task watch reached its command or retained snapshot deadline; observation is incomplete",
        ))?.map_err(super::managed_error)?;
        if state.finished {
            return Ok(());
        }
        match outcome {
            ManagedTaskWatchOutcome::StreamEnded(_) => {
                if state.reconnects >= crate::MAX_TASK_WATCH_RECONNECTS {
                    return Err(McpError::internal_error(
                        "OAuth Task watch stream ended before terminal task state; reconnect budget exhausted",
                    ));
                }
                state.reconnects += 1;
            }
            ManagedTaskWatchOutcome::Terminal(_) | ManagedTaskWatchOutcome::ObserverStopped(_) => {
                return Err(McpError::internal_error(
                    "OAuth Task watch stopped without publishing its final observation",
                ));
            }
        }
    }
}

#[cfg(unix)]
fn reconnect_delay(
    task: &fastmcp_protocol::tasks_extension::Task,
    elapsed: std::time::Duration,
) -> McpResult<std::time::Duration> {
    Ok(crate::task_poll::interval(task)?.saturating_sub(elapsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};

    fn parse(arguments: &[&str], global_first: bool) -> (TaskConnection, TaskAction) {
        let flags = [
            "--http-url",
            "https://mcp.example/mcp",
            "--oauth-client-id",
            "native-client",
            "--oauth-issuer",
            "https://issuer.example",
        ];
        let mut argv = vec!["fastmcp", "tasks"];
        if global_first {
            argv.extend(flags);
        }
        argv.extend_from_slice(arguments);
        if !global_first {
            argv.extend(flags);
        }
        let crate::Commands::Tasks { connection, action } =
            crate::Cli::try_parse_from(argv).unwrap().command
        else {
            panic!("Tasks command");
        };
        (connection, action)
    }

    #[test]
    fn oauth_task_global_arguments_admit_every_control_without_missing_clap_ids() {
        crate::Cli::command().debug_assert();
        for arguments in [
            vec!["get", "task-1"],
            vec!["cancel", "task-1"],
            vec!["watch", "task-1", "--poll"],
            vec!["watch", "task-1", "--max-events", "1"],
            vec!["update", "task-1", "--input-file", "unopened-input.json"],
            vec!["update", "task-1", "--interactive"],
        ] {
            for global_first in [false, true] {
                let (connection, action) = parse(&arguments, global_first);
                assert!(connection.oauth.enabled());
                assert_eq!(connection.timeout_secs(), 300);
                assert_eq!(validate(&connection, &action).is_ok(), cfg!(unix));
            }
        }
        // Non-OAuth task commands retain the 30-second default.
        let crate::Commands::Tasks {
            connection: plain, ..
        } = crate::Cli::try_parse_from([
            "fastmcp",
            "tasks",
            "get",
            "task-1",
            "--http-url",
            "https://mcp.example/mcp",
        ])
        .unwrap()
        .command
        else {
            panic!("Tasks command");
        };
        assert!(!plain.oauth.enabled());
        assert_eq!(plain.timeout_secs(), 30);
    }

    #[test]
    fn oauth_task_authority_and_input_refusals_precede_all_effects() {
        for change in 0..7 {
            let (mut connection, action) = parse(&["get", "task-1"], false);
            match change {
                0 => connection.http_url = Some("http://mcp.example/mcp".to_owned()),
                1 => connection.bearer_token_file = Some("unopened-credential".into()),
                2 => connection.server = Some("unstarted-server".to_owned()),
                3 => connection.websocket_url = Some("wss://other.example/mcp".to_owned()),
                4 => connection.server_arg.push("unstarted-argument".to_owned()),
                5 => connection.oauth.oauth_issuer = Some("http://issuer.example".to_owned()),
                6 => {
                    connection.oauth.oauth_scope =
                        vec!["tasks:read".to_owned(), "tasks:read".to_owned()];
                }
                _ => unreachable!(),
            }
            assert!(
                validate(&connection, &action).is_err(),
                "changed authority {change}"
            );
        }
        let (connection, _) = parse(&["get", "task-1"], false);
        for (input_file, interactive_input) in [(None, false), (Some("unopened".into()), true)] {
            let action = TaskAction::Update {
                task_id: "task-1".to_owned(),
                input_file,
                interactive_input,
            };
            assert!(validate(&connection, &action).is_err());
        }
        for max_events in [0, 10_001] {
            let action = TaskAction::Watch {
                task_id: "task-1".to_owned(),
                poll: false,
                max_events,
            };
            assert!(validate(&connection, &action).is_err());
        }
    }

    #[test]
    fn oauth_task_cli_refuses_mixed_credentials_and_respects_explicit_deadline() {
        let (connection, action) = parse(&["get", "task-1", "--timeout", "7"], false);
        assert_eq!(connection.timeout_secs(), 7);
        assert_eq!(validate(&connection, &action).is_ok(), cfg!(unix));
        // Explicit --timeout equal to the non-OAuth default overrides the 300s OAuth default.
        let (explicit_30, _) = parse(&["get", "task-1", "--timeout", "30"], false);
        assert_eq!(explicit_30.timeout_secs(), 30);
        for extra in [
            vec!["--bearer-token-file", "unopened-credential"],
            vec!["--server", "unstarted-server"],
            vec!["--websocket-url", "wss://other.example/mcp"],
            vec!["--legacy-sse-url", "https://mcp.example/sse"],
        ] {
            let mut arguments = vec![
                "fastmcp",
                "tasks",
                "get",
                "task-1",
                "--http-url",
                "https://mcp.example/mcp",
                "--oauth-client-id",
                "native-client",
                "--oauth-issuer",
                "https://issuer.example",
            ];
            arguments.extend(extra);
            assert!(crate::Cli::try_parse_from(arguments).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn oauth_task_reconnect_honors_omitted_and_explicit_poll_intervals() {
        use std::time::Duration;
        let mut value = serde_json::json!({
            "taskId":"observed", "status":"working", "createdAt":"2090-01-01T00:00:00Z",
            "lastUpdatedAt":"2090-01-01T00:00:00Z", "ttlMs":null,
        });
        let task = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            reconnect_delay(&task, Duration::ZERO).unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            reconnect_delay(&task, Duration::from_millis(250)).unwrap(),
            Duration::from_millis(750)
        );
        assert_eq!(
            reconnect_delay(&task, Duration::from_secs(2)).unwrap(),
            Duration::ZERO
        );
        value["pollIntervalMs"] = serde_json::json!(2500);
        let task = serde_json::from_value(value).unwrap();
        assert_eq!(
            reconnect_delay(&task, Duration::from_secs(1)).unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            reconnect_delay(&task, Duration::from_secs(3)).unwrap(),
            Duration::ZERO
        );
    }
}
