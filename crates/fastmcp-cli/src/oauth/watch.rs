//! Core catalog/resource observation through one memory-only OAuth login.

use asupersync::Cx;
use fastmcp_core::{McpError, McpResult};
use fastmcp_protocol::SubscriptionFilter;

use crate::{OperationBudget, WatchArguments};

pub(crate) fn validate(watch: &WatchArguments) -> McpResult<()> {
    if !watch.oauth.enabled() {
        return Ok(());
    }
    if watch.server.is_some()
        || !watch.server_arg.is_empty()
        || watch.websocket_url.is_some()
        || watch.bearer_token_file.is_some()
        || watch.restart_attempts != 0
    {
        return Err(McpError::invalid_params(
            "OAuth watch requires a single modern-only HTTPS endpoint without bearer files or stdio restart",
        ));
    }
    let plan = crate::http_inspect_protocol_plan(
        watch.http_url.as_deref(),
        None,
        None,
        watch.protocol_policy,
    )?;
    watch.oauth.discovery_plan(&plan)?;
    if !cfg!(unix) {
        return Err(super::platform_unavailable());
    }
    Ok(())
}

pub(crate) async fn run(
    cx: &Cx,
    watch: &WatchArguments,
    filter: SubscriptionFilter,
    budget: OperationBudget,
) -> McpResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (cx, watch, filter, budget);
        Err(super::platform_unavailable())
    }
    #[cfg(unix)]
    {
        run_unix(cx, watch, filter, budget).await
    }
}

#[cfg(unix)]
async fn run_unix(
    cx: &Cx,
    watch: &WatchArguments,
    filter: SubscriptionFilter,
    budget: OperationBudget,
) -> McpResult<()> {
    use fastmcp_client::{
        HttpSubscriptionRecoveryPolicy, HttpSubscriptionWatchEvent,
        ModernHttpSubscriptionListenEvent, ModernHttpSubscriptionTermination,
        StdioSubscriptionEvent,
    };
    use fastmcp_core::McpRequestCancellation;
    use std::time::Duration;

    let plan = crate::http_inspect_protocol_plan(
        watch.http_url.as_deref(),
        None,
        None,
        watch.protocol_policy,
    )?;
    let identity = serde_json::json!({
        "method": "subscriptions/listen",
        "notifications": filter,
    });
    let mut authorized = super::Connection::open(
        cx,
        &watch.oauth,
        plan,
        budget,
        crate::CallTaskMode::Core,
        Some(identity),
    )
    .await?;
    let cancellation = McpRequestCancellation::new();
    let mut observation = Observation {
        cx,
        budget,
        output: crate::WatchOutput::new(watch),
        end: None,
        error: None,
    };
    // Count one initial ACK, every selected notification, and a gap plus
    // replacement ACK per admitted recovery. CLI admission caps this at 10017.
    let maximum = watch.max_events as usize + 1 + 2 * watch.reconnect_attempts as usize;
    const MAX_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
    let client = &mut authorized.client;
    let outcome = if watch.reconnect_attempts == 0 {
        let mut observer = |event: &ModernHttpSubscriptionListenEvent| observation.stream(event);
        authorized
            .terminal
            .wait(cx, &cancellation, async {
                crate::watch_remaining(cx, budget)?;
                client
                    .listen_core_events_with_cancellation(
                        cx,
                        &cancellation,
                        filter,
                        maximum,
                        MAX_PAYLOAD_BYTES,
                        &mut observer,
                    )
                    .await
                    .map_err(super::managed_error)
            })
            .await
    } else {
        let policy = HttpSubscriptionRecoveryPolicy::new(
            watch.reconnect_attempts as usize,
            crate::watch_remaining(cx, budget)?,
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
        .map_err(|_| McpError::invalid_params("invalid OAuth watch recovery limits"))?;
        let mut observer = |event: &HttpSubscriptionWatchEvent| observation.recovery(event);
        authorized
            .terminal
            .wait(cx, &cancellation, async {
                crate::watch_remaining(cx, budget)?;
                client
                    .listen_core_events_recovering_with_cancellation(
                        cx,
                        &cancellation,
                        filter,
                        policy,
                        maximum,
                        MAX_PAYLOAD_BYTES,
                        &mut observer,
                    )
                    .await
                    .map_err(super::managed_error)
            })
            .await
    }?;
    // Managed cancellation, expiry and authority checks win over a callback's
    // local stop. Only after successful custody settlement may output succeed.
    crate::watch_remaining(cx, budget)?;
    if let Some(error) = observation.error {
        return Err(error);
    }
    let end = match outcome {
        Some(ModernHttpSubscriptionTermination::Complete(_)) => observation
            .output
            .observe(cx, budget, StdioSubscriptionEvent::Terminal)?
            .ok_or_else(|| McpError::invalid_request("OAuth watch terminal was not admitted"))?,
        Some(ModernHttpSubscriptionTermination::Cancelled(_)) => {
            return Err(McpError::new(
                fastmcp_core::McpErrorCode::RequestCancelled,
                "watch subscription was cancelled by the server; start a new watch to resume",
            ));
        }
        None => observation.end.ok_or_else(|| {
            McpError::invalid_request(
                "OAuth watch stopped without an admitted terminal or event limit",
            )
        })?,
    };
    // The managed SDK already closed this response; retire the command login
    // before publishing the same bounded summary as every other watch path.
    drop(authorized);
    observation.output.finish(end)
}

#[cfg(unix)]
struct Observation<'a> {
    cx: &'a Cx,
    budget: OperationBudget,
    output: crate::WatchOutput,
    end: Option<crate::WatchEnd>,
    error: Option<McpError>,
}

#[cfg(unix)]
impl Observation<'_> {
    fn admitted(
        &mut self,
        result: McpResult<Option<crate::WatchEnd>>,
    ) -> std::ops::ControlFlow<()> {
        match result {
            Ok(None) => std::ops::ControlFlow::Continue(()),
            Ok(Some(end)) => {
                self.end = Some(end);
                std::ops::ControlFlow::Break(())
            }
            Err(error) => {
                self.error = Some(error);
                std::ops::ControlFlow::Break(())
            }
        }
    }

    fn stream(
        &mut self,
        event: &fastmcp_client::ModernHttpSubscriptionListenEvent,
    ) -> std::ops::ControlFlow<()> {
        use fastmcp_client::{ModernHttpSubscriptionListenEvent, StdioSubscriptionEvent};
        let event = match event {
            ModernHttpSubscriptionListenEvent::Acknowledged { accepted_filter } => {
                StdioSubscriptionEvent::Acknowledged(accepted_filter.clone())
            }
            ModernHttpSubscriptionListenEvent::Notification(notification) => {
                StdioSubscriptionEvent::Notification(notification.clone())
            }
            _ => {
                return self.admitted(Err(McpError::invalid_request(
                    "OAuth core watch received an unrelated event",
                )));
            }
        };
        let result = self.output.observe(self.cx, self.budget, event);
        self.admitted(result)
    }

    fn recovery(
        &mut self,
        event: &fastmcp_client::HttpSubscriptionWatchEvent,
    ) -> std::ops::ControlFlow<()> {
        use fastmcp_client::HttpSubscriptionWatchEvent;
        let result = match event {
            HttpSubscriptionWatchEvent::Stream { event, .. } => return self.stream(event),
            HttpSubscriptionWatchEvent::ObservationGap {
                previous_request_id,
                reconnection_attempt,
            } => self.output.observation_gap(
                self.cx,
                self.budget,
                previous_request_id,
                *reconnection_attempt,
            ),
            HttpSubscriptionWatchEvent::Recovered {
                previous_request_id,
                request_id,
                reconnection_attempt,
                accepted_filter,
            } => self.output.recovered(
                self.cx,
                self.budget,
                previous_request_id,
                request_id,
                *reconnection_attempt,
                accepted_filter,
            ),
        };
        self.admitted(result.map(|()| None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn parsed(extra: &[&str]) -> WatchArguments {
        let mut args = vec![
            "fastmcp",
            "watch",
            "--http-url",
            "https://mcp.example/mcp",
            "--tools",
            "--oauth-client-id",
            "native-client",
            "--oauth-issuer",
            "https://issuer.example",
        ];
        args.extend_from_slice(extra);
        let crate::Commands::Watch { watch } = crate::Cli::try_parse_from(args).unwrap().command
        else {
            panic!("watch command");
        };
        watch
    }

    #[test]
    fn oauth_core_watch_admits_explicit_filters_and_bounded_recovery() {
        let watch = parsed(&[
            "--resources",
            "--prompts",
            "--resource",
            "test://status",
            "--reconnect-attempts",
            "8",
            "--max-events",
            "10000",
        ]);
        assert_eq!(watch.timeout, 300);
        assert_eq!(watch.protocol_policy, crate::CliProtocolPolicy::ModernOnly);
        assert_eq!(validate(&watch).is_ok(), cfg!(unix));
        let filter = watch.filter().unwrap();
        assert_eq!(filter.tools_list_changed, Some(true));
        assert_eq!(filter.resources_list_changed, Some(true));
        assert_eq!(filter.prompts_list_changed, Some(true));
        assert_eq!(
            filter.resource_subscriptions,
            Some(vec!["test://status".to_owned()])
        );
        assert!(filter.additional.is_empty());
    }

    #[test]
    fn oauth_core_watch_refuses_changed_authority_before_terminal_or_network() {
        for change in 0..6 {
            let mut watch = parsed(&[]);
            match change {
                0 => watch.http_url = Some("http://mcp.example/mcp".to_owned()),
                1 => watch.oauth.oauth_issuer = Some("http://issuer.example".to_owned()),
                2 => watch.bearer_token_file = Some("must-not-be-read".into()),
                3 => watch.server = Some("must-not-be-started".to_owned()),
                4 => watch.protocol_policy = crate::CliProtocolPolicy::Auto,
                5 => watch.restart_attempts = 1,
                _ => unreachable!(),
            }
            assert!(validate(&watch).is_err(), "case {change}");
        }
    }
}
