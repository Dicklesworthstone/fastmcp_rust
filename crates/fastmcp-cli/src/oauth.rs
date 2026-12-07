//! Explicit, memory-only OAuth for one interactive HTTPS CLI command.
//!
//! The SDK owns discovery, PKCE, the native callback, credential rotation and
//! every authenticated request. The CLI supplies the exact operator-selected
//! issuer/client/scopes and one controlling-terminal browser handoff. It never
//! writes a grant to disk or turns an application failure into login or replay.

use std::path::Path;

use asupersync::Cx;
use fastmcp_client::http_auth::discovery::{OAuthDiscoveryPlan, TrustedOAuthIssuer};
use fastmcp_client::{CanonicalHttpUrl, ClientProtocolPlan};
use fastmcp_core::{McpError, McpResult};
use fastmcp_protocol::protocol_policy::ProtocolPolicy;

use super::{CallTaskMode, InspectFormat, OperationBudget, OperationConnection};

/// Flattened only into commands that execute through the managed OAuth client.
// `clap` derives `--oauth-client-id`, `--oauth-issuer`, and `--oauth-scope`
// directly from these field names.
#[allow(clippy::struct_field_names)]
#[derive(clap::Args, Default)]
pub(super) struct Arguments {
    /// Preregistered public OAuth client ID (S256 PKCE, token authentication
    /// "none"). Selects modern-only HTTPS and needs a Unix controlling terminal.
    /// Review the issuer, type yes, then open the
    /// displayed URL in your browser. Login and refresh tokens remain in memory
    /// for this command only. Register /oauth/callback on an IP-literal loopback
    /// redirect with an ephemeral port. OAuth defaults --timeout to 300 seconds.
    #[arg(long, value_name = "ID", requires_all = ["oauth_issuer", "http_url"],
        conflicts_with_all = [
            "bearer_token_file", "server", "websocket_url",
            "legacy_sse_url", "legacy_message_url",
        ])]
    oauth_client_id: Option<String>,
    /// Exact trusted HTTPS authorization-server issuer. Metadata cannot select
    /// another issuer or an endpoint on an unapproved origin.
    #[arg(long, value_name = "URL", requires = "oauth_client_id")]
    oauth_issuer: Option<String>,
    /// Explicit requested scope (repeatable). Discovery validates these against
    /// resource and issuer metadata; omission sends no scope parameter. Peer
    /// challenges cannot widen this selection or trigger automatic relogin.
    #[arg(long, value_name = "SCOPE", requires = "oauth_client_id")]
    oauth_scope: Vec<String>,
}

impl Arguments {
    pub(super) fn enabled(&self) -> bool {
        self.oauth_client_id.is_some()
            || self.oauth_issuer.is_some()
            || !self.oauth_scope.is_empty()
    }

    /// Complete side-effect-free admission precedes terminal and network I/O.
    fn discovery_plan(&self, plan: &ClientProtocolPlan) -> McpResult<OAuthDiscoveryPlan> {
        let invalid = || {
            McpError::invalid_params(
                "OAuth requires --protocol-policy modern-only, an exact HTTPS --http-url, a preregistered --oauth-client-id, an exact trusted HTTPS --oauth-issuer, and bounded distinct --oauth-scope values",
            )
        };
        if plan.policy() != ProtocolPolicy::ModernOnly {
            return Err(invalid());
        }
        let resource = plan
            .modern_post_target()
            .and_then(|value| CanonicalHttpUrl::parse(value).ok())
            .filter(|url| url.scheme() == "https")
            .ok_or_else(invalid)?;
        let issuer = TrustedOAuthIssuer::new(
            self.oauth_issuer.as_deref().ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())?;
        OAuthDiscoveryPlan::new(
            resource,
            vec![issuer],
            self.oauth_client_id.as_deref().ok_or_else(invalid)?,
            self.oauth_scope.clone(),
        )
        .map_err(|_| invalid())
    }
}

pub(super) fn validate_operation(
    connection: &OperationConnection,
    mode: CallTaskMode,
) -> McpResult<()> {
    if !connection.oauth.enabled() {
        return Ok(());
    }
    if connection.server.is_some()
        || connection.websocket_url.is_some()
        || connection.bearer_token_file.is_some()
        || !connection.input_capability.is_empty()
        || connection.interactive_input
        || connection.resume_result_file.is_some()
        || connection.input_responses_file.is_some()
        || mode != CallTaskMode::Core
    {
        return Err(McpError::invalid_params(
            "OAuth commands require a single modern-only HTTPS endpoint without bearer files, Task creation/watch, input capabilities, or saved continuations",
        ));
    }
    let plan = super::http_inspect_protocol_plan(
        connection.http_url.as_deref(),
        connection.legacy_sse_url.as_deref(),
        connection.legacy_message_url.as_deref(),
        connection.protocol_policy,
    )?;
    connection.oauth.discovery_plan(&plan)?;
    if !cfg!(unix) {
        return Err(platform_unavailable());
    }
    Ok(())
}

fn platform_unavailable() -> McpError {
    McpError::invalid_params(
        "interactive OAuth requires an attached Unix controlling terminal; credentials were not acquired and no MCP action was sent",
    )
}

#[cfg(unix)]
pub(super) fn managed_error(
    error: fastmcp_client::http_auth::managed::client::ManagedHttpClientError,
) -> McpError {
    use fastmcp_client::http_auth::managed::client::ManagedHttpClientError;
    use fastmcp_client::http_auth::managed::OAuthSessionError;

    match error {
        ManagedHttpClientError::Session(OAuthSessionError::Cancelled) => McpError::request_cancelled(),
        ManagedHttpClientError::Request { code: Some(code) } => McpError::new(
            code,
            "authenticated MCP request failed; no action was retried",
        ),
        _ => McpError::internal_error(
            "managed OAuth MCP operation failed; no application action was retried and no automatic login was attempted",
        ),
    }
}

#[cfg(unix)]
struct Connection {
    terminal: super::interactive_input::Session,
    client: fastmcp_client::http_auth::managed::client::ManagedHttpClient,
    session: fastmcp_client::http_auth::managed::ManagedOAuthSession,
}

#[cfg(unix)]
impl Connection {
    async fn open(
        cx: &Cx,
        arguments: &Arguments,
        plan: ClientProtocolPlan,
        budget: OperationBudget,
    ) -> McpResult<Self> {
        use std::time::Duration;
        use fastmcp_client::http_auth::managed::client::ManagedHttpClient;

        let discovery = arguments
            .discovery_plan(&plan)?
            .with_timeout(budget.remaining(cx)?.min(Duration::from_secs(120)))
            .map_err(|_| McpError::invalid_params("invalid OAuth discovery deadline"))?;
        let identity = serde_json::json!({
            "resource": plan.modern_post_target(),
            "issuer": arguments.oauth_issuer,
            "clientId": arguments.oauth_client_id,
            "requestedScopes": arguments.oauth_scope,
        });
        let mut terminal = super::interactive_input::Session::open_oauth(cx, identity, budget)
            .map_err(|_| platform_unavailable())?;
        let session = terminal.oauth_login(cx, discovery).await?;
        let remaining = budget.remaining(cx)?;
        let builder = super::http_client_builder(plan, None)?
            .request_timeout_policy(OperationBudget::request_policy(remaining)?);
        let client = ManagedHttpClient::new(session.clone(), builder, remaining)
            .map_err(managed_error)?;
        Ok(Self { terminal, client, session })
    }
}

#[cfg(unix)]
impl Drop for Connection {
    fn drop(&mut self) {
        self.client.close();
        self.session.close();
    }
}

pub(super) async fn operation(
    cx: &Cx,
    connection: &OperationConnection,
    method: &'static str,
    parameters: serde_json::Value,
    budget: OperationBudget,
) -> McpResult<Option<fastmcp_protocol::CoreResult>> {
    #[cfg(not(unix))]
    {
        let _ = (cx, connection, method, parameters, budget);
        Err(platform_unavailable())
    }
    #[cfg(unix)]
    {
        use fastmcp_core::McpRequestCancellation;
        use serde_json::json;

        let plan = super::http_inspect_protocol_plan(
            connection.http_url.as_deref(), None, None, connection.protocol_policy,
        )?;
        let mut authorized = Connection::open(cx, &connection.oauth, plan, budget).await?;
        let cancellation = McpRequestCancellation::new();
        let client = &mut authorized.client;
        let action = async {
            budget.remaining(cx)?;
            let target = |field| parameters.get(field).and_then(serde_json::Value::as_str)
                .ok_or_else(|| McpError::invalid_params("invalid authenticated MCP operation"));
            let result = match method {
                "tools/call" => client.call_tool_with_cancellation(
                    cx, &cancellation, target("name")?,
                    parameters.get("arguments").cloned().unwrap_or_else(|| json!({})),
                ).await,
                "resources/read" => client.read_resource_with_cancellation(
                    cx, &cancellation, target("uri")?,
                ).await,
                "prompts/get" => {
                    let arguments = serde_json::from_value(
                        parameters.get("arguments").cloned().unwrap_or_else(|| json!({})),
                    ).map_err(|_| McpError::invalid_params("prompt arguments must be strings"))?;
                    client.get_prompt_with_cancellation(cx, &cancellation, target("name")?, arguments).await
                }
                "completion/complete" => {
                    let params = serde_json::from_value(parameters.clone())
                        .map_err(|_| McpError::invalid_params("invalid completion arguments"))?;
                    client.complete_with_cancellation(cx, &cancellation, params).await
                }
                _ => return Err(McpError::invalid_params("unsupported authenticated MCP operation")),
            };
            result.map(Some).map_err(managed_error)
        };
        authorized.terminal.wait(cx, &cancellation, action).await
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn inspect(
    cx: &Cx,
    arguments: &Arguments,
    plan: ClientProtocolPlan,
    format: InspectFormat,
    output: Option<&Path>,
    max_pages: u32,
    timeout: u64,
) -> McpResult<()> {
    arguments.discovery_plan(&plan)?;
    #[cfg(not(unix))]
    {
        let _ = (cx, format, output, max_pages, timeout);
        Err(platform_unavailable())
    }
    #[cfg(unix)]
    {
        let budget = OperationBudget::new(timeout)?;
        let acquisition = async {
            let mut authorized = Connection::open(cx, arguments, plan, budget).await?;
            let cancellation = fastmcp_core::McpRequestCancellation::new();
            let client = &mut authorized.client;
            let catalogs = async {
                let discovery = client.server_discovery_with_cancellation(cx, &cancellation)
                    .await.map_err(managed_error)?;
                let server_info = super::InspectIdentity::from_discovery(None, Some(&discovery));
                let capabilities = super::InspectCapabilities::final_from_discovery(discovery.capabilities());
                let (truncated, tools, resources, templates, prompts) = super::inspect_catalogs(
                    cx, &mut super::InspectClient::OAuth(client), &capabilities, max_pages,
                ).await?;
                Ok((server_info, capabilities, truncated, tools, resources, templates, prompts))
            };
            authorized.terminal.wait(cx, &cancellation, catalogs).await
        };
        let (server_info, capabilities, truncated, tools, resources, templates, prompts) =
            super::bounded_http_inspect(cx, timeout, acquisition).await?;
        let status = super::InspectProtocolStatus::new(
            super::CliProtocolPolicy::ModernOnly, fastmcp_protocol::FINAL_PROTOCOL_VERSION,
        )?;
        super::write_inspect_report(
            server_info.as_ref(), &capabilities, &tools, &resources, &templates,
            &prompts, truncated, status, format, output,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn parse_operation(extra: &[&str]) -> OperationConnection {
        let mut arguments = vec![
            "fastmcp", "call", "echo", "--http-url", "https://mcp.example/mcp",
            "--oauth-client-id", "native-client", "--oauth-issuer", "https://issuer.example",
        ];
        arguments.extend_from_slice(extra);
        let super::super::Commands::Call { connection, .. } =
            super::super::Cli::try_parse_from(arguments).unwrap().command
        else {
            panic!("call command");
        };
        connection
    }

    #[test]
    fn oauth_selection_defaults_to_modern_and_admits_exact_https_policy() {
        let connection = parse_operation(&["--oauth-scope", "tools:read"]);
        assert_eq!(connection.protocol_policy, super::super::CliProtocolPolicy::ModernOnly);
        assert_eq!(connection.timeout, 300);
        assert_eq!(validate_operation(&connection, CallTaskMode::Core).is_ok(), cfg!(unix));
        let cli = super::super::Cli::try_parse_from([
            "fastmcp", "inspect", "--http-url", "https://mcp.example/mcp",
            "--oauth-client-id", "native-client", "--oauth-issuer", "https://issuer.example",
        ]).unwrap();
        let super::super::Commands::Inspect { oauth, protocol_policy, .. } = cli.command else {
            panic!("inspect command");
        };
        assert!(oauth.enabled());
        assert_eq!(protocol_policy, super::super::CliProtocolPolicy::ModernOnly);
    }

    #[test]
    fn oauth_selection_refuses_one_changed_authority_or_operation_before_effects() {
        for change in 0..7 {
            let mut connection = parse_operation(&["--oauth-scope", "tools:read"]);
            match change {
                0 => connection.http_url = Some("http://mcp.example/mcp".to_owned()),
                1 => connection.oauth.oauth_issuer = Some("http://issuer.example".to_owned()),
                2 => connection.oauth.oauth_scope.push("tools:read".to_owned()),
                3 => connection.bearer_token_file = Some("credential-must-not-be-opened".into()),
                4 => connection.interactive_input = true,
                5 => connection.server = Some("server-must-not-be-started".to_owned()),
                6 => connection.protocol_policy = super::super::CliProtocolPolicy::Auto,
                _ => unreachable!(),
            }
            assert!(validate_operation(&connection, CallTaskMode::Core).is_err(), "case {change}");
        }
        let connection = parse_operation(&[]);
        assert!(validate_operation(&connection, CallTaskMode::Receipt).is_err());
        assert!(validate_operation(&connection, CallTaskMode::Wait).is_err());
    }

    #[test]
    fn oauth_clap_rejects_mixed_credentials_and_preserves_explicit_policy() {
        let explicit = parse_operation(&["--protocol-policy", "auto"]);
        assert_eq!(explicit.protocol_policy, super::super::CliProtocolPolicy::Auto);
        assert!(validate_operation(&explicit, CallTaskMode::Core).is_err());
        for command in ["inspect", "call"] {
            let mut args = vec!["fastmcp", command];
            if command == "call" {
                args.push("echo");
            }
            args.extend([
                "--http-url", "https://mcp.example/mcp", "--oauth-client-id", "native-client",
                "--oauth-issuer", "https://issuer.example", "--bearer-token-file", "unopened",
            ]);
            assert!(super::super::Cli::try_parse_from(args).is_err());
        }
    }
}
