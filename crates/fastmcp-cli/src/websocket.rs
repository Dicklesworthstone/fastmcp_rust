//! Selected-era WebSocket CLI operations on the native client.
//!
//! Upgrade, discovery and every request share the command's original budget.
//! The connection remains owned until explicit close, including when a request
//! times out. Auto may open one fresh transport after an eligible modern
//! discovery refusal; application requests are never replayed or downgraded.

use std::collections::HashMap;
use std::path::Path;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite};
use asupersync::net::TcpStream;
use asupersync::tls::TlsStream;
use fastmcp_client::{ClientBuilder, ClientProtocolPlan, WebSocketClient};
use fastmcp_core::{McpError, McpRequestCancellation, McpResult};
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::{ClientCapabilities, CoreResult};
use fastmcp_transport::websocket::{AsyncWsClientTransport, WebSocketBearerToken};

#[cfg(not(feature = "legacy-2024-11-05"))]
use super::LEGACY_PROTOCOL_POLICY_FEATURE;
#[cfg(unix)]
use super::interactive_input;
use super::{
    CallTaskMode, CliProtocolPolicy, CoreOperation, InspectCapabilities, InspectClient,
    InspectFormat, InspectIdentity, InspectProtocolStatus, OperationBudget, OperationConnection,
    OutputMutationMetadata, PEER_FIELD_LIMIT, TestReport, TestResult, WatchArguments, WatchControl,
    WatchEnd, WatchOutput, combine_test_failure_with_output, failed_test_result,
    finish_inspect_acquisition_async, http_test_timeout_error, inspect_catalogs, operation_failure,
    operation_input_capabilities, print_test_result, read_bearer_token_file, run_test,
    sanitize_peer_text, skipped_test, validate_websocket_cli_policy, write_inspect_report,
    write_stdout, write_test_report,
};
#[cfg(feature = "tasks")]
use super::{
    MAX_TASK_WATCH_RECONNECTS, TaskAction, TaskCallResult, TaskCommandBudget, TaskOutput,
    TaskWatchStep, emitted_operation_task_outcome, finish_operation_task_wait,
    observe_task_notification, operation_task_wait_policy, prepare_task_call_result,
    reconcile_task_snapshot, task_poll, task_poll_delay, validate_task_watch_acknowledgement,
    wait_for_task_poll_delay,
};

mod legacy_watch;

pub(super) enum Connection {
    Plain(Box<WebSocketClient<TcpStream>>),
    Tls(Box<WebSocketClient<TlsStream<TcpStream>>>),
}

impl Connection {
    async fn connect(
        cx: &Cx,
        url: &str,
        bearer: Option<&WebSocketBearerToken>,
        protocol_policy: CliProtocolPolicy,
        capabilities: ClientCapabilities,
        budget: OperationBudget,
    ) -> McpResult<Self> {
        Self::connect_with_handlers(
            cx,
            url,
            bearer,
            protocol_policy,
            capabilities,
            fastmcp_client::ReverseRequestHandlers::new(),
            budget,
        )
        .await
    }

    async fn connect_with_handlers(
        cx: &Cx,
        url: &str,
        bearer: Option<&WebSocketBearerToken>,
        protocol_policy: CliProtocolPolicy,
        capabilities: ClientCapabilities,
        handlers: fastmcp_client::ReverseRequestHandlers,
        budget: OperationBudget,
    ) -> McpResult<Self> {
        let remaining = budget.remaining(cx)?;
        let policy = OperationBudget::request_policy(remaining)?;
        asupersync::time::timeout(
            cx.now(),
            remaining,
            Box::pin(Self::connect_with_policy_and_handlers(
                cx,
                url,
                bearer,
                protocol_policy,
                capabilities,
                handlers,
                policy,
            )),
        )
        .await
        .map_err(|_| OperationBudget::timeout_error())?
    }

    // The caller owns the single setup deadline so it can retain typed local
    // timeout provenance without inspecting any peer-controlled McpError data.
    async fn connect_with_policy(
        cx: &Cx,
        url: &str,
        bearer: Option<&WebSocketBearerToken>,
        protocol_policy: CliProtocolPolicy,
        capabilities: ClientCapabilities,
        policy: fastmcp_client::RequestTimeoutPolicy,
    ) -> McpResult<Self> {
        Self::connect_with_policy_and_handlers(
            cx,
            url,
            bearer,
            protocol_policy,
            capabilities,
            fastmcp_client::ReverseRequestHandlers::new(),
            policy,
        )
        .await
    }

    async fn connect_with_policy_and_handlers(
        cx: &Cx,
        url: &str,
        bearer: Option<&WebSocketBearerToken>,
        protocol_policy: CliProtocolPolicy,
        capabilities: ClientCapabilities,
        handlers: fastmcp_client::ReverseRequestHandlers,
        policy: fastmcp_client::RequestTimeoutPolicy,
    ) -> McpResult<Self> {
        validate_websocket_cli_policy(protocol_policy)?;
        if url.len() > 8192
            || url.chars().any(char::is_control)
            || !(url.starts_with("ws://") || url.starts_with("wss://"))
        {
            return Err(McpError::invalid_params(
                "--websocket-url must be a ws:// or wss:// URL of at most 8192 bytes",
            ));
        }
        // Validate before opening any socket; never include a URL or parser
        // error in diagnostics because its path/query may contain secrets.
        let endpoint = asupersync::net::websocket::WsUrl::parse(url).map_err(|_| {
            McpError::invalid_params("--websocket-url must be a valid ws:// or wss:// URL")
        })?;
        if bearer.is_some() && !endpoint.tls {
            return Err(McpError::invalid_params(
                "--bearer-token-file requires a wss:// --websocket-url",
            ));
        }
        if endpoint.tls {
            Ok(Self::Tls(Box::new(
                connect_client(
                    cx,
                    protocol_policy,
                    capabilities,
                    handlers,
                    policy,
                    |factory_cx| {
                        let factory_cx = factory_cx.clone();
                        async move {
                            let transport = match bearer {
                                Some(token) => {
                                    AsyncWsClientTransport::connect_wss_with_bearer(
                                        &factory_cx,
                                        url,
                                        token,
                                    )
                                    .await
                                }
                                None => AsyncWsClientTransport::connect_wss(&factory_cx, url).await,
                            };
                            transport.map_err(|_| {
                                McpError::internal_error(
                                    "could not establish the TLS WebSocket transport",
                                )
                            })
                        }
                    },
                )
                .await?,
            )))
        } else {
            Ok(Self::Plain(Box::new(
                connect_client(
                    cx,
                    protocol_policy,
                    capabilities,
                    handlers,
                    policy,
                    |factory_cx| {
                        let factory_cx = factory_cx.clone();
                        async move {
                            AsyncWsClientTransport::connect(&factory_cx, url)
                                .await
                                .map_err(|_| {
                                    McpError::internal_error(
                                        "could not establish the WebSocket transport",
                                    )
                                })
                        }
                    },
                )
                .await?,
            )))
        }
    }

    fn session(&self) -> &fastmcp_client::ClientSession {
        match self {
            Self::Plain(client) => client.session(),
            Self::Tls(client) => client.session(),
        }
    }

    async fn close(&mut self, cx: &Cx) -> McpResult<()> {
        match self {
            Self::Plain(client) => client.close(cx).await,
            Self::Tls(client) => client.close(cx).await,
        }
        .map_err(|error| operation_failure(error, "WebSocket connection cleanup failed"))
    }

    pub(super) async fn page(
        &mut self,
        cx: &Cx,
        method: &'static str,
        parameters: serde_json::Value,
    ) -> McpResult<CoreResult> {
        match self {
            Self::Plain(client) => {
                client.clear_final_result_cache();
                Box::pin(client.list_catalog_page(cx, method, parameters)).await
            }
            Self::Tls(client) => {
                client.clear_final_result_cache();
                Box::pin(client.list_catalog_page(cx, method, parameters)).await
            }
        }
        .map_err(|error| operation_failure(error, "WebSocket catalog request failed"))
    }
}

async fn connect_client<IO, F, Fut>(
    cx: &Cx,
    protocol_policy: CliProtocolPolicy,
    capabilities: ClientCapabilities,
    handlers: fastmcp_client::ReverseRequestHandlers,
    policy: fastmcp_client::RequestTimeoutPolicy,
    mut fresh_transport: F,
) -> McpResult<WebSocketClient<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(&Cx) -> Fut,
    Fut: std::future::Future<Output = McpResult<AsyncWsClientTransport<IO>>>,
{
    let builder = ClientBuilder::new()
        .protocol_plan(ClientProtocolPlan::websocket(
            protocol_policy.protocol_policy(),
        ))
        .capabilities(capabilities)
        .reverse_request_handlers(handlers)
        .request_timeout_policy(policy);
    // The native Auto driver owns fallback eligibility, first-connection
    // cleanup and the shared deadline. Every factory invocation receives its
    // narrowed caller and opens the same immutable URL with the same TLS policy
    // and borrowed credential. No application request is replayed after failure.
    let connection = if protocol_policy == CliProtocolPolicy::Auto {
        Box::pin(builder.connect_websocket_auto_with_cx(cx, fresh_transport)).await
    } else {
        let transport = Box::pin(fresh_transport(cx)).await?;
        Box::pin(builder.connect_websocket_with_cx(cx, transport)).await
    };
    connection.map_err(|error| operation_failure(error, "WebSocket MCP negotiation failed"))
}

/// Admit the secure destination before opening a credential file. The same
/// validated credential remains borrowed by every eligible Auto connection.
fn read_websocket_bearer_token(
    url: &str,
    path: Option<&Path>,
) -> McpResult<Option<WebSocketBearerToken>> {
    path.map(|path| {
        if url.len() > 8192 || url.chars().any(char::is_control) {
            return Err(McpError::invalid_params("invalid authenticated WebSocket endpoint"));
        }
        let endpoint = asupersync::net::websocket::WsUrl::parse(url)
            .map_err(|_| McpError::invalid_params("invalid authenticated WebSocket endpoint"))?;
        let authority = url
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""));
        if !endpoint.tls || url.contains('#') || authority.is_some_and(|host| host.contains('@')) {
            return Err(McpError::invalid_params(
                "--bearer-token-file requires a wss:// --websocket-url without userinfo or a fragment",
            ));
        }
        read_bearer_token_file(path, |token| {
            WebSocketBearerToken::new(token.to_owned()).map_err(|_| {
                McpError::invalid_params("--bearer-token-file contains an invalid bearer token")
            })
        })
    }).transpose()
}

fn session_capabilities(session: &fastmcp_client::ClientSession) -> McpResult<InspectCapabilities> {
    match session.selected_era() {
        Some(ProtocolEra::Modern2026) => {
            let discovery = session.server_discovery().ok_or_else(|| {
                McpError::internal_error(
                    "modern WebSocket negotiation completed without a discovery result",
                )
            })?;
            Ok(InspectCapabilities::final_from_discovery(
                discovery.capabilities(),
            ))
        }
        #[cfg(feature = "legacy-2024-11-05")]
        Some(ProtocolEra::Legacy2024) => Ok(InspectCapabilities::Legacy(
            session.server_capabilities().clone(),
        )),
        #[cfg(not(feature = "legacy-2024-11-05"))]
        Some(_) => Err(McpError::invalid_params(format!(
            "FeatureUnavailable: {} is compiled out; legacy WebSocket inspection cannot run",
            LEGACY_PROTOCOL_POLICY_FEATURE,
        ))),
        None => Err(McpError::internal_error(
            "WebSocket negotiation completed without a selected protocol era",
        )),
    }
}

/// One watch owns this connection until explicit bounded close. Modern
/// listeners validate their request-owned filter; legacy observation retains
/// the initialized connection and acknowledged resource subscriptions.
pub(super) async fn watch(
    cx: &Cx,
    url: &str,
    options: &WatchArguments,
    filter: fastmcp_protocol::SubscriptionFilter,
    control: &mut WatchControl,
    output: &mut WatchOutput,
) -> McpResult<WatchEnd> {
    let bearer = read_websocket_bearer_token(url, options.bearer_token_file.as_deref())?;
    let budget = control.budget;
    let mut connection = control
        .wait(
            cx,
            Connection::connect(
                cx,
                url,
                bearer.as_ref(),
                options.protocol_policy,
                ClientCapabilities::default(),
                budget,
            ),
        )
        .await?;
    let acquisition = match &mut connection {
        Connection::Plain(client) => {
            Box::pin(execute_watch(cx, client, filter, control, output)).await
        }
        Connection::Tls(client) => {
            Box::pin(execute_watch(cx, client, filter, control, output)).await
        }
    };
    // Closing both native halves retires the subscription even if the peer
    // never acknowledges cancellation. No event is read during settlement.
    finish_inspect_acquisition_async(acquisition, connection.close(cx)).await
}

async fn execute_watch<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    filter: fastmcp_protocol::SubscriptionFilter,
    control: &mut WatchControl,
    output: &mut WatchOutput,
) -> McpResult<WatchEnd>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if client.selected_protocol_era() == fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024
    {
        return legacy_watch::execute(cx, client, filter, control, output).await;
    }
    control
        .wait(cx, async {
            client
                .open_subscriptions_listener(cx, filter)
                .await
                .map_err(|error| {
                    operation_failure(error, "could not open the watch WebSocket subscription")
                })
        })
        .await?;
    let cancellation = McpRequestCancellation::new();
    loop {
        let event = control
            .wait(cx, async {
                client
                    .next_subscription_event(cx, &cancellation)
                    .await
                    .map_err(|error| {
                        operation_failure(
                            error,
                            "watch WebSocket stream failed; no reconnection was attempted",
                        )
                    })
            })
            .await?;
        if let Some(end) = output.observe(cx, control.budget, event)? {
            return Ok(end);
        }
    }
}

pub(super) async fn operation(
    cx: &Cx,
    url: &str,
    connection: &OperationConnection,
    operation: CoreOperation<'_>,
    parameters: serde_json::Value,
    budget: OperationBudget,
    mode: CallTaskMode,
) -> McpResult<Option<CoreResult>> {
    #[cfg(unix)]
    let mut interaction = connection
        .interactive_input
        .then(|| {
            interactive_input::Session::open(
                cx,
                connection,
                operation.method(),
                &parameters,
                budget,
            )
        })
        .transpose()?;
    #[cfg(unix)]
    let cancellation = McpRequestCancellation::new();
    let bearer = read_websocket_bearer_token(url, connection.bearer_token_file.as_deref())?;
    let capabilities = operation_input_capabilities(&connection.input_capability);
    #[cfg(all(unix, feature = "tasks"))]
    let handlers = interaction
        .as_ref()
        .filter(|_| mode == CallTaskMode::Wait)
        .map_or_else(fastmcp_client::ReverseRequestHandlers::new, |interaction| {
            interaction.task_input_handlers(&capabilities)
        });
    #[cfg(not(all(unix, feature = "tasks")))]
    let handlers = fastmcp_client::ReverseRequestHandlers::new();
    let connect = Connection::connect_with_handlers(
        cx,
        url,
        bearer.as_ref(),
        connection.protocol_policy,
        capabilities,
        handlers,
        budget,
    );
    #[cfg(unix)]
    let mut client = match interaction.as_mut() {
        Some(interaction) => interaction.wait(cx, &cancellation, connect).await?,
        None => connect.await?,
    };
    #[cfg(not(unix))]
    let mut client = connect.await?;
    let acquisition = async {
        #[cfg(unix)]
        if let Some(interaction) = interaction.as_mut() {
            #[cfg(feature = "tasks")]
            if mode != CallTaskMode::Core {
                return match &mut client {
                    Connection::Plain(client) => {
                        Box::pin(interaction.websocket_task_operation(
                            cx,
                            client,
                            &cancellation,
                            connection,
                            parameters,
                            mode,
                        ))
                        .await
                    }
                    Connection::Tls(client) => {
                        Box::pin(interaction.websocket_task_operation(
                            cx,
                            client,
                            &cancellation,
                            connection,
                            parameters,
                            mode,
                        ))
                        .await
                    }
                };
            }
            let result = match &mut client {
                Connection::Plain(client) => {
                    Box::pin(interaction.websocket_operation(
                        cx,
                        client,
                        &cancellation,
                        operation.method(),
                        parameters,
                    ))
                    .await
                }
                Connection::Tls(client) => {
                    Box::pin(interaction.websocket_operation(
                        cx,
                        client,
                        &cancellation,
                        operation.method(),
                        parameters,
                    ))
                    .await
                }
            };
            return result.map(Some);
        }
        match &mut client {
            Connection::Plain(client) => {
                Box::pin(execute(
                    cx, client, connection, operation, parameters, budget, mode,
                ))
                .await
            }
            Connection::Tls(client) => {
                Box::pin(execute(
                    cx, client, connection, operation, parameters, budget, mode,
                ))
                .await
            }
        }
    }
    .await;
    finish_inspect_acquisition_async(acquisition, client.close(cx)).await
}

async fn execute<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    connection: &OperationConnection,
    operation: CoreOperation<'_>,
    parameters: serde_json::Value,
    budget: OperationBudget,
    mode: CallTaskMode,
) -> McpResult<Option<CoreResult>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cancellation = McpRequestCancellation::new();
    #[cfg(feature = "tasks")]
    if mode != CallTaskMode::Core {
        return task_aware_tool_call(
            cx,
            client,
            connection,
            parameters,
            budget,
            mode,
            &cancellation,
        )
        .await;
    }
    #[cfg(not(feature = "tasks"))]
    {
        let _ = connection;
        debug_assert!(mode == CallTaskMode::Core);
    }
    let request = async {
        match operation {
            CoreOperation::Complete(_) => {
                let parameters =
                    serde_json::from_value::<fastmcp_client::CompletionParams>(parameters)
                        .map_err(|_| {
                            McpError::invalid_params("completion parameters are invalid")
                        })?;
                client
                    .complete_with_cancellation(cx, &cancellation, parameters)
                    .await
            }
            CoreOperation::Call(name) => {
                client
                    .call_tool_with_cancellation(
                        cx,
                        &cancellation,
                        name,
                        parameters
                            .get("arguments")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({})),
                    )
                    .await
            }
            CoreOperation::Read(uri) => {
                client
                    .read_resource_with_cancellation(cx, &cancellation, uri)
                    .await
            }
            CoreOperation::Prompt(name) => {
                let arguments = parameters
                    .get("arguments")
                    .cloned()
                    .map(serde_json::from_value::<HashMap<String, String>>)
                    .transpose()
                    .map_err(|_| McpError::invalid_params("prompt arguments must contain strings"))?
                    .unwrap_or_default();
                client
                    .get_prompt_with_cancellation(cx, &cancellation, name, arguments)
                    .await
            }
        }
    };
    asupersync::time::timeout(cx.now(), budget.remaining(cx)?, Box::pin(request))
        .await
        .map_err(|_| OperationBudget::timeout_error())?
        .map(Some)
        .map_err(|error| {
            operation_failure(error, "MCP WebSocket request failed; no action was retried")
        })
}

#[cfg(feature = "tasks")]
async fn task_aware_tool_call<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    connection: &OperationConnection,
    parameters: serde_json::Value,
    budget: OperationBudget,
    mode: CallTaskMode,
    cancellation: &McpRequestCancellation,
) -> McpResult<Option<CoreResult>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let name = parameters
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| McpError::invalid_params("task observation requires a tool name"))?;
    let arguments = parameters
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let created = asupersync::time::timeout(
        cx.now(),
        budget.remaining(cx)?,
        Box::pin(client.call_tool_final_outcome_with_cancellation(
            cx,
            cancellation,
            name,
            arguments,
        )),
    )
    .await
    .map_err(|_| OperationBudget::timeout_error())?
    .map_err(|error| {
        operation_failure(error, "MCP WebSocket request failed; no action was retried")
    })?;
    let mut task = match prepare_task_call_result(connection, created, mode)? {
        TaskCallResult::Core(result) => return Ok(Some(result)),
        TaskCallResult::Published => return Ok(None),
        TaskCallResult::Observe(task) => task,
    };
    if !matches!(
        task.task(),
        fastmcp_protocol::tasks_extension::Task::Working(_)
    ) {
        return emitted_operation_task_outcome(task.task()).map(|()| None);
    }
    let remaining = budget.remaining(cx)?;
    let outcome = asupersync::time::timeout(
        cx.now(),
        remaining,
        Box::pin(task.wait_with_websocket(
            cx,
            client,
            cancellation,
            operation_task_wait_policy(remaining)?,
        )),
    )
    .await
    .map_err(|_| OperationBudget::timeout_error())
    .and_then(|result| {
        result.map_err(|error| {
            operation_failure(error, "task observation failed; no action was retried")
        })
    });
    finish_operation_task_wait(connection, task.task(), outcome)?;
    Ok(None)
}

pub(super) async fn inspect(
    cx: &Cx,
    url: &str,
    bearer_token_file: Option<&Path>,
    protocol_policy: CliProtocolPolicy,
    format: InspectFormat,
    output: Option<&Path>,
    max_pages: u32,
    timeout: u64,
) -> McpResult<()> {
    let budget = OperationBudget::new(timeout)?;
    let bearer = read_websocket_bearer_token(url, bearer_token_file)?;
    let mut client = Connection::connect(
        cx,
        url,
        bearer.as_ref(),
        protocol_policy,
        ClientCapabilities::default(),
        budget,
    )
    .await?;
    let acquisition = async {
        let session = client.session();
        let info =
            InspectIdentity::from_discovery(session.server_info(), session.server_discovery());
        let capabilities = session_capabilities(session)?;
        let status = InspectProtocolStatus::new(protocol_policy, session.protocol_version())?;
        let catalogs = asupersync::time::timeout(
            cx.now(),
            budget.remaining(cx)?,
            Box::pin(inspect_catalogs(
                cx,
                &mut InspectClient::WebSocket(&mut client),
                &capabilities,
                max_pages,
            )),
        )
        .await
        .map_err(|_| OperationBudget::timeout_error())??;
        Ok((info, capabilities, status, catalogs))
    }
    .await;
    let (info, capabilities, status, (truncated, tools, resources, templates, prompts)) =
        finish_inspect_acquisition_async(acquisition, client.close(cx)).await?;
    write_inspect_report(
        info.as_ref(),
        &capabilities,
        &tools,
        &resources,
        &templates,
        &prompts,
        truncated,
        status,
        format,
        output,
    )
}

/// Tests the same native connection users inspect and call. The handshake and
/// each probe have their own absolute bound; the native response waits retain
/// the selected idle policy. Cleanup settles before any final report is written.
pub(super) async fn test(
    cx: &Cx,
    url: &str,
    bearer_token_file: Option<&Path>,
    protocol_policy: CliProtocolPolicy,
    idle_timeout_secs: u64,
    absolute_timeout_secs: u64,
    verbose: bool,
    json_output: bool,
) -> McpResult<()> {
    use std::time::{Duration, Instant};

    let total_start = Instant::now();
    let absolute_timeout = Duration::from_secs(absolute_timeout_secs);
    let policy = fastmcp_client::RequestTimeoutPolicy::new(
        Duration::from_secs(idle_timeout_secs),
        absolute_timeout,
    )?;
    let budget = OperationBudget::new(absolute_timeout_secs)?;
    let bearer = read_websocket_bearer_token(url, bearer_token_file)?;
    if !json_output {
        write_stdout(
            &format!(
                "Testing server: {}",
                sanitize_peer_text(url, PEER_FIELD_LIMIT)
            ),
            "test output",
            true,
        )?;
    }
    let init_start = Instant::now();
    let connection = bounded_websocket_test(
        cx,
        budget.remaining(cx)?,
        Connection::connect_with_policy(
            cx,
            url,
            bearer.as_ref(),
            protocol_policy,
            ClientCapabilities::default(),
            policy,
        ),
    )
    .await;
    let mut client = match connection {
        Ok(client) => client,
        Err(mut error) => {
            let result = failed_test_result("initialize", init_start.elapsed(), &error);
            if !json_output {
                if let Err(output_error) = print_test_result(&result, verbose) {
                    return Err(combine_test_failure_with_output(error, output_error));
                }
            }
            let report = TestReport {
                server: url.to_owned(),
                success: false,
                tests: vec![result],
                total_duration_ms: total_start.elapsed().as_secs_f64() * 1000.0,
            };
            if let Err(output_error) = write_test_report(&report, json_output) {
                error = combine_test_failure_with_output(error, output_error);
            }
            return Err(error);
        }
    };
    let mut results = vec![TestResult {
        name: "initialize".to_owned(),
        success: true,
        skipped: false,
        duration_ms: init_start.elapsed().as_secs_f64() * 1000.0,
        details: Some(format!(
            "protocol {} over WebSocket",
            client.session().protocol_version()
        )),
        error: None,
        timeout_source: None,
        mutation: OutputMutationMetadata::default(),
        machine_text: None,
    }];
    let probes = match &mut client {
        Connection::Plain(client) => test_probes(cx, client, absolute_timeout).await,
        Connection::Tls(client) => test_probes(cx, client, absolute_timeout).await,
    };
    results.extend(probes);
    results.push(
        run_test(cx, "cleanup", async |cx| {
            client.close(cx).await?;
            Ok("WebSocket connection closed".to_owned())
        })
        .await,
    );
    let all_passed = results.iter().all(|result| result.success);
    let report = TestReport {
        server: url.to_owned(),
        success: all_passed,
        tests: results,
        total_duration_ms: total_start.elapsed().as_secs_f64() * 1000.0,
    };
    if !json_output {
        for result in &report.tests {
            print_test_result(result, verbose)?;
        }
    }
    write_test_report(&report, json_output)?;
    if all_passed {
        Ok(())
    } else {
        Err(McpError::internal_error("Some tests failed"))
    }
}

/// Only this locally owned deadline grants a timeout-source classification.
/// Native MCP errors may contain arbitrary peer data, so their text and data
/// are replaced rather than treating a forged timeout tuple as local evidence.
async fn bounded_websocket_test<T>(
    cx: &Cx,
    absolute_timeout: std::time::Duration,
    operation: impl std::future::Future<Output = McpResult<T>>,
) -> McpResult<T> {
    asupersync::time::timeout(cx.now(), absolute_timeout, Box::pin(operation))
        .await
        .map_err(|_| http_test_timeout_error(fastmcp_client::RequestTimeoutSource::Absolute))?
        .map_err(|error| McpError::new(error.code, "WebSocket MCP probe failed"))
}

async fn test_probes<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    absolute_timeout: std::time::Duration,
) -> Vec<TestResult>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let capabilities = match session_capabilities(client.session()) {
        Ok(capabilities) => capabilities,
        Err(error) => {
            return vec![failed_test_result(
                "capabilities",
                std::time::Duration::ZERO,
                &error,
            )];
        }
    };
    let mut results = vec![
        run_test(cx, "ping", async |cx| {
            // The native client selects server/discover for modern liveness
            // and the exact ping method for an initialized legacy connection.
            bounded_websocket_test(cx, absolute_timeout, client.ping(cx)).await?;
            Ok("server responded".to_owned())
        })
        .await,
    ];
    for (name, capability, method) in super::TEST_CATALOGS {
        let result = if capabilities.advertises(capability) {
            run_test(cx, name, async |cx| {
                client.clear_final_result_cache();
                let response = bounded_websocket_test(
                    cx,
                    absolute_timeout,
                    client.list_catalog_page(cx, method, serde_json::json!({})),
                )
                .await?;
                super::catalog_probe_details(method, response)
            })
            .await
        } else {
            skipped_test(name, &format!("server did not advertise {capability}"))
        };
        results.push(result);
    }
    results
}

/// Runs an explicit control command for an already accepted Task. Discovery,
/// every RPC, subscription and output retain the original Tasks deadline.
/// A timeout ends observation; only the Cancel action sends `tasks/cancel`.
#[cfg(feature = "tasks")]
pub(super) async fn tasks(
    cx: &Cx,
    url: &str,
    bearer_token_file: Option<&Path>,
    output: &TaskOutput,
    budget: TaskCommandBudget,
    action: &TaskAction,
    task_id: fastmcp_protocol::FinalTaskId,
    inputs: Option<fastmcp_protocol::TaskInputResponses>,
) -> McpResult<()> {
    let operation_budget = OperationBudget {
        deadline: budget.deadline,
    };
    let bearer = read_websocket_bearer_token(url, bearer_token_file)?;
    let mut client = Connection::connect(
        cx,
        url,
        bearer.as_ref(),
        CliProtocolPolicy::ModernOnly,
        ClientCapabilities::default(),
        operation_budget,
    )
    .await?;
    // Keep the connection outside the timeout future so cleanup still runs
    // when an in-flight RPC, output or subscription wait is abandoned.
    let acquisition = async {
        let remaining = operation_budget.remaining(cx)?;
        let request = async {
            match &mut client {
                Connection::Plain(client) => {
                    Box::pin(execute_task(
                        cx, client, output, budget, action, task_id, inputs,
                    ))
                    .await
                }
                Connection::Tls(client) => {
                    Box::pin(execute_task(
                        cx, client, output, budget, action, task_id, inputs,
                    ))
                    .await
                }
            }
        };
        asupersync::time::timeout(cx.now(), remaining, Box::pin(request))
            .await
            .map_err(|_| OperationBudget::timeout_error())?
    }
    .await;
    finish_inspect_acquisition_async(acquisition, client.close(cx)).await
}

/// Keep the selected socket alive through terminal review and its one update.
#[cfg(all(unix, feature = "tasks"))]
pub(super) async fn interactive_task_update(
    cx: &Cx,
    url: &str,
    bearer_token_file: Option<&Path>,
    output: &TaskOutput,
    budget: TaskCommandBudget,
    task_id: fastmcp_protocol::FinalTaskId,
    interaction: &mut interactive_input::Session,
    cancellation: &McpRequestCancellation,
) -> McpResult<()> {
    let operation_budget = OperationBudget {
        deadline: budget.deadline,
    };
    let bearer = read_websocket_bearer_token(url, bearer_token_file)?;
    let connect = Connection::connect(
        cx,
        url,
        bearer.as_ref(),
        CliProtocolPolicy::ModernOnly,
        ClientCapabilities::default(),
        operation_budget,
    );
    let mut client = interaction.wait(cx, cancellation, connect).await?;
    let acquisition = match &mut client {
        Connection::Plain(client) => {
            Box::pin(interaction.task_update_with_websocket(
                cx,
                client,
                cancellation,
                output,
                budget,
                task_id,
            ))
            .await
        }
        Connection::Tls(client) => {
            Box::pin(interaction.task_update_with_websocket(
                cx,
                client,
                cancellation,
                output,
                budget,
                task_id,
            ))
            .await
        }
    };
    finish_inspect_acquisition_async(acquisition, client.close(cx)).await
}

#[cfg(feature = "tasks")]
async fn execute_task<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    output: &TaskOutput,
    budget: TaskCommandBudget,
    action: &TaskAction,
    task_id: fastmcp_protocol::FinalTaskId,
    inputs: Option<fastmcp_protocol::TaskInputResponses>,
) -> McpResult<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cancellation = McpRequestCancellation::new();
    budget.remaining()?;
    if matches!(action, TaskAction::Cancel { .. }) {
        let result = client
            .cancel_task_final(cx, task_id)
            .await
            .map_err(|error| {
                operation_failure(
                    error,
                    "WebSocket Task cancellation failed; no action was retried",
                )
            })?;
        return output.write_event(cx, "cancellation-acknowledged", &result);
    }
    let mut handle = client
        .attach_final_task(cx, &cancellation, task_id)
        .await
        .map_err(|error| operation_failure(error, "WebSocket Task read failed"))?;
    match action {
        TaskAction::Get { .. } => output.write_event(cx, "snapshot", handle.task()),
        TaskAction::Update { .. } => {
            budget.remaining()?;
            let result = handle
                .resume_input_with_websocket(
                    cx,
                    client,
                    &cancellation,
                    inputs.ok_or_else(|| McpError::invalid_params("missing input responses"))?,
                )
                .await
                .map_err(|error| {
                    operation_failure(error, "WebSocket Task update failed; no action was retried")
                })?;
            output.write_event(cx, "update-acknowledged", &result)
        }
        TaskAction::Watch {
            max_events, poll, ..
        } => {
            Box::pin(watch_task(
                cx,
                client,
                output,
                budget,
                &mut handle,
                *max_events,
                *poll,
                &cancellation,
            ))
            .await
        }
        TaskAction::Cancel { .. } => unreachable!("cancel returned before reading a snapshot"),
    }
}

#[cfg(feature = "tasks")]
async fn watch_task<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    output: &TaskOutput,
    budget: TaskCommandBudget,
    handle: &mut fastmcp_client::FinalTaskHandle,
    max_events: u64,
    poll: bool,
    cancellation: &McpRequestCancellation,
) -> McpResult<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use fastmcp_client::StdioTaskSubscriptionEvent;

    let mut latest_task = handle.task().clone();
    if poll {
        struct WebSocketPollRead<'a, IO>
        where
            IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        {
            cx: &'a Cx,
            client: &'a mut WebSocketClient<IO>,
            handle: &'a mut fastmcp_client::FinalTaskHandle,
            cancellation: &'a McpRequestCancellation,
        }
        impl<IO> crate::task_poll::TaskPollRead for WebSocketPollRead<'_, IO>
        where
            IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        {
            fn read<'a>(
                &'a mut self,
                _remaining: std::time::Duration,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = McpResult<fastmcp_protocol::tasks_extension::Task>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    self.handle
                        .poll_with_websocket(self.cx, self.client, self.cancellation)
                        .await
                        .cloned()
                        .map_err(|error| operation_failure(error, "WebSocket Task read failed"))
                })
            }
        }
        let expected = handle.task_id().clone();
        return task_poll::watch(
            cx,
            output,
            budget,
            &expected,
            latest_task,
            max_events,
            WebSocketPollRead {
                cx,
                client,
                handle,
                cancellation,
            },
        )
        .await;
    }
    let mut last_poll = std::time::Instant::now();
    let task_id = handle.task_id().clone();
    let Some(mut clock) = task_poll::start(cx, output, budget, &task_id, &latest_task)? else {
        return Ok(());
    };
    let mut filter = fastmcp_protocol::SubscriptionFilter::default();
    fastmcp_protocol::set_task_subscription_ids(&mut filter, vec![task_id.clone()])
        .map_err(|_| McpError::invalid_params("invalid task watch filter"))?;
    clock
        .until(
            cx,
            &latest_task,
            client.open_final_task_subscription_listener(cx, filter.clone()),
        )
        .await?
        .map_err(|error| operation_failure(error, "WebSocket Task watch could not start"))?;
    let mut updates = 0;
    let mut reconnects = 0;
    let mut reconnect_ack_pending = false;
    loop {
        let event = clock
            .until(
                cx,
                &latest_task,
                client.next_final_task_subscription_event(cx, cancellation),
            )
            .await?
            .map_err(|error| operation_failure(error, "WebSocket Task watch failed"))?;
        let reconnect = match event {
            StdioTaskSubscriptionEvent::Acknowledged(accepted) => {
                validate_task_watch_acknowledgement(&accepted, &task_id)?;
                clock.output(cx, &latest_task, output)?.write_event(
                    cx,
                    "watch-acknowledged",
                    &accepted,
                )?;
                false
            }
            StdioTaskSubscriptionEvent::Notification(notification) => {
                match observe_task_notification(
                    cx,
                    output,
                    &mut clock,
                    &mut latest_task,
                    notification.params.task,
                    &mut updates,
                    max_events,
                    &mut last_poll,
                )? {
                    TaskWatchStep::Pending => {
                        asupersync::runtime::yield_now().await;
                        continue;
                    }
                    TaskWatchStep::Finished => return Ok(()),
                    TaskWatchStep::Reconcile { reconnect } => reconnect,
                }
            }
            StdioTaskSubscriptionEvent::Terminal => true,
        };
        // The listener remains active during the read after acknowledgement:
        // this closes the initial read/listen race without losing later events.
        if let Some(delay) =
            task_poll_delay(last_poll, latest_task.base().poll_interval_ms.as_ref())?
        {
            clock
                .until(
                    cx,
                    &latest_task,
                    wait_for_task_poll_delay(cx, budget, delay),
                )
                .await??;
        }
        let task = Box::pin(clock.until(
            cx,
            &latest_task,
            handle.poll_with_websocket(cx, client, cancellation),
        ))
        .await?
        .map_err(|error| operation_failure(error, "WebSocket Task reconciliation failed"))?
        .clone();
        last_poll = std::time::Instant::now();
        clock.accept(cx, &latest_task, &task)?;
        let output = clock.output(cx, &task, output)?;
        if reconnect_ack_pending && !reconnect {
            output.write_event(
                cx,
                "watch-reconnected",
                &serde_json::json!({"attempt": reconnects, "task": task}),
            )?;
            reconnect_ack_pending = false;
        }
        if reconcile_task_snapshot(cx, &output, &latest_task, &task, &mut updates, max_events)? {
            return Ok(());
        }
        latest_task = task;
        if reconnect {
            if reconnects >= MAX_TASK_WATCH_RECONNECTS {
                return Err(McpError::internal_error(
                    "task watch stream ended before terminal task state; reconnect budget exhausted",
                ));
            }
            reconnects += 1;
            clock
                .until(
                    cx,
                    &latest_task,
                    client.open_final_task_subscription_listener(cx, filter.clone()),
                )
                .await?
                .map_err(|error| {
                    operation_failure(error, "WebSocket Task watch could not resume")
                })?;
            reconnect_ack_pending = true;
        }
    }
}

#[cfg(test)]
mod bearer_tests {
    use super::*;
    use crate::build_cli_runtime;
    use std::path::PathBuf;

    fn token_file(contents: &[u8]) -> PathBuf {
        use std::fmt::Write as _;
        use std::io::Write as _;
        let identifier = fastmcp_core::draw_security_identifier().unwrap();
        let mut suffix = String::with_capacity(identifier.as_bytes().len() * 2);
        for byte in identifier.as_bytes() {
            let _ = write!(suffix, "{byte:02x}");
        }
        let path = std::env::temp_dir().join(format!("fastmcp-wss-bearer-{suffix}"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(contents).unwrap();
        path
    }

    #[test]
    fn websocket_bearer_file_accepts_bounded_tokens_and_rejects_invalid_contents() {
        for contents in [
            b"Canary-09._~+/==".as_slice(),
            b"Canary-09._~+/==\n".as_slice(),
            b"Canary-09._~+/==\r\n".as_slice(),
        ] {
            let path = token_file(contents);
            let token = read_websocket_bearer_token("wss://localhost/mcp", Some(&path))
                .unwrap()
                .unwrap();
            let diagnostic = format!("{token:?}");
            assert!(!diagnostic.contains("Canary"));
            assert!(!diagnostic.contains(&path.display().to_string()));
        }
        for contents in [
            Vec::new(),
            b"\n".to_vec(),
            b"Canary\ninjected".to_vec(),
            b"Canary secret".to_vec(),
            b"Canary\xff".to_vec(),
            b"Canary:injected".to_vec(),
            vec![b'a'; 16 * 1024 + 1],
        ] {
            let path = token_file(&contents);
            let error =
                read_websocket_bearer_token("wss://localhost/mcp", Some(&path)).unwrap_err();
            assert!(!error.message.contains("Canary"));
            assert!(!error.message.contains(&path.display().to_string()));
        }
    }

    #[test]
    fn websocket_bearer_rejects_unsafe_destination_before_reading_file() {
        let missing = Path::new("/fastmcp-wss-credential-must-not-be-opened");
        for endpoint in [
            "ws://127.0.0.1:1/mcp",
            "wss://user:password@localhost/mcp",
            "wss://localhost/mcp#fragment",
            "wss://localhost/mcp\r\nInjected: value",
        ] {
            let error = read_websocket_bearer_token(endpoint, Some(missing)).unwrap_err();
            assert!(!error.message.contains("readable regular"));
            assert!(!error.message.contains("password"));
            assert!(!error.message.contains("Injected"));
        }
        assert!(
            read_websocket_bearer_token("ws://localhost/mcp", None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn websocket_bearer_plaintext_connection_is_refused_before_contact() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("ws://{}/mcp", listener.local_addr().unwrap());
        let token = WebSocketBearerToken::new("Canary-token".to_owned()).unwrap();
        build_cli_runtime().unwrap().block_on(async {
            let cx = Cx::current().unwrap();
            let policy = fastmcp_client::RequestTimeoutPolicy::new(
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(2),
            )
            .unwrap();
            let result = Connection::connect_with_policy(
                &cx,
                &endpoint,
                Some(&token),
                CliProtocolPolicy::ModernOnly,
                ClientCapabilities::default(),
                policy,
            )
            .await;
            let Err(error) = result else {
                panic!("plaintext bearer connection was admitted");
            };
            assert!(error.message.contains("wss://"));
            assert!(!error.message.contains("Canary"));
        });
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
        );
    }
}

#[cfg(all(test, feature = "tasks"))]
mod tests {
    use super::*;
    use crate::{Cli, Commands, ProtocolPolicy, RuntimeBuilder, build_cli_runtime};
    use asupersync::net::tcp::VirtualTcpStream;
    use clap::Parser as _;
    use fastmcp_protocol::{
        DiscoveryCacheHints, JsonRpcMessage, RequestId, ServerBehavior, ServerBehaviorRegistry,
        ServerDiscoverCapabilities, ServerDiscoverResult, ServerInfo,
    };
    use fastmcp_transport::websocket::AsyncWsServerTransport;
    use serde_json::{Value, json};

    fn task(updated: &str, message: &str, completed: bool) -> Value {
        let mut task = json!({
            "taskId": "cli-watch-task",
            "status": if completed { "completed" } else { "working" },
            "createdAt": "2026-07-28T00:00:00Z",
            "lastUpdatedAt": updated,
            "statusMessage": message,
            "ttlMs": null,
        });
        if completed {
            task["result"] = json!({"content": [{"type": "text", "text": "finished"}]});
        }
        task
    }

    fn task_response(id: i64, task: &Value) -> Value {
        let mut result = task.clone();
        result["resultType"] = json!("complete");
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    }

    fn task_notification(task: &Value) -> Value {
        let mut params = task.clone();
        params["_meta"] = json!({"io.modelcontextprotocol/subscriptionId": 3});
        json!({"jsonrpc": "2.0", "method": "notifications/tasks", "params": params})
    }

    #[test]
    fn websocket_call_accept_task_finishes_without_an_observation_request() {
        build_cli_runtime().unwrap().block_on(async {
            let cx = Cx::current().unwrap();
            let (client_io, peer_io) = VirtualTcpStream::pair(
                "127.0.0.1:45251".parse().unwrap(),
                "127.0.0.1:45252".parse().unwrap(),
            );
            let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
            let discovery = json!({"jsonrpc":"2.0", "id":1, "result":{
                "resultType":"complete", "supportedVersions":["2026-07-28"],
                "capabilities":{"tools":{}, "extensions":{"io.modelcontextprotocol/tasks":{}}},
                "ttlMs":0, "cacheScope":"private"
            }});
            let mut created = task("2026-07-28T00:00:00Z", "accepted", false);
            created["resultType"] = json!("task");
            // There is deliberately no response to any observation request.
            for frame in [
                discovery,
                json!({"jsonrpc":"2.0", "id":2, "result":created}),
            ] {
                peer.send(&cx, &serde_json::from_value(frame).unwrap())
                    .await
                    .unwrap();
            }
            let mut client = ClientBuilder::new()
                .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
                .connect_websocket_with_cx(&cx, AsyncWsClientTransport::from_upgraded(client_io))
                .await
                .unwrap();
            let cli = Cli::try_parse_from([
                "fastmcp",
                "call",
                "background",
                "--accept-task",
                "--json",
                "--protocol-policy",
                "modern-only",
                "--websocket-url",
                "ws://localhost/mcp",
            ])
            .unwrap();
            let Commands::Call { connection, .. } = cli.command else {
                panic!("call expected")
            };
            let result = execute(
                &cx,
                &mut client,
                &connection,
                CoreOperation::Call("background"),
                json!({"name":"background","arguments":{}}),
                OperationBudget::new(2).unwrap(),
                CallTaskMode::Receipt,
            )
            .await
            .unwrap();
            assert!(result.is_none(), "the creation receipt was already emitted");
            client.close(&cx).await.unwrap();
            for expected in ["server/discover", "tools/call"] {
                let message = asupersync::time::timeout(
                    cx.now(),
                    std::time::Duration::from_secs(1),
                    Box::pin(peer.recv(&cx)),
                )
                .await
                .unwrap()
                .unwrap();
                let JsonRpcMessage::Request(request) = message else {
                    panic!("request expected")
                };
                assert_eq!(request.method, expected);
            }
        });
    }

    #[test]
    fn websocket_task_watch_poll_uses_only_get_and_retains_terminal_result() {
        RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let (client_io, peer_io) = VirtualTcpStream::pair(
                    "127.0.0.1:45251".parse().unwrap(),
                    "127.0.0.1:45252".parse().unwrap(),
                );
                let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
                let discovery = json!({"jsonrpc":"2.0","id":1,"result":{
                    "resultType":"complete","supportedVersions":["2026-07-28"],
                    "capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}},
                    "ttlMs":0,"cacheScope":"private"
                }});
                let mut initial = task("2026-07-28T00:00:00Z", "initial", false);
                initial["pollIntervalMs"] = json!(1);
                let terminal = task("2026-07-28T00:00:02Z", "finished", true);
                for frame in [
                    discovery,
                    task_response(2, &initial),
                    task_response(3, &terminal),
                ] {
                    peer.send(&cx, &serde_json::from_value(frame).unwrap())
                        .await
                        .unwrap();
                }
                let mut client = ClientBuilder::new()
                    .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
                    .connect_websocket_with_cx(
                        &cx,
                        AsyncWsClientTransport::from_upgraded(client_io),
                    )
                    .await
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                let mut handle = client
                    .attach_final_task(
                        &cx,
                        &cancellation,
                        fastmcp_protocol::FinalTaskId::parse("cli-watch-task").unwrap(),
                    )
                    .await
                    .unwrap();
                let budget = TaskCommandBudget {
                    deadline: std::time::Instant::now() + std::time::Duration::from_secs(3),
                };
                let output = TaskOutput { json: true, budget };
                watch_task(
                    &cx,
                    &mut client,
                    &output,
                    budget,
                    &mut handle,
                    1,
                    true,
                    &cancellation,
                )
                .await
                .unwrap();
                assert_eq!(serde_json::to_value(handle.task()).unwrap(), terminal);
                client.close(&cx).await.unwrap();
                for (index, method) in ["server/discover", "tasks/get", "tasks/get"]
                    .into_iter()
                    .enumerate()
                {
                    let message = asupersync::time::timeout(
                        cx.now(),
                        std::time::Duration::from_secs(1),
                        Box::pin(peer.recv(&cx)),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    let JsonRpcMessage::Request(request) = message else {
                        panic!("expected request")
                    };
                    assert_eq!(request.method, method);
                    assert_eq!(request.id, Some(RequestId::Number((index + 1) as i64)));
                }
            });
    }

    #[test]
    fn websocket_task_watch_idle_listener_expires_before_command_timeout() {
        build_cli_runtime().unwrap().block_on(async {
            let cx = Cx::current().unwrap();
            let (client_io, peer_io) = VirtualTcpStream::pair(
                "127.0.0.1:45251".parse().unwrap(),
                "127.0.0.1:45252".parse().unwrap(),
            );
            let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
            let discovery = json!({"jsonrpc":"2.0","id":1,"result":{
                "resultType":"complete","supportedVersions":["2026-07-28"],
                "capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}},
                "ttlMs":0,"cacheScope":"private"
            }});
            peer.send(&cx, &serde_json::from_value(discovery).unwrap())
                .await
                .unwrap();
            let mut client = ClientBuilder::new()
                .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
                .connect_websocket_with_cx(&cx, AsyncWsClientTransport::from_upgraded(client_io))
                .await
                .unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            let mut initial = task(&now, "live", false);
            initial["createdAt"] = json!(now);
            initial["ttlMs"] = json!(1500);
            peer.send(
                &cx,
                &serde_json::from_value(task_response(2, &initial)).unwrap(),
            )
            .await
            .unwrap();
            let cancellation = McpRequestCancellation::new();
            let mut handle = client
                .attach_final_task(
                    &cx,
                    &cancellation,
                    fastmcp_protocol::FinalTaskId::parse("cli-watch-task").unwrap(),
                )
                .await
                .unwrap();
            let budget = TaskCommandBudget {
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(8),
            };
            let output = TaskOutput { json: true, budget };
            // Keep the socket open without acknowledging the listener.
            let result = asupersync::time::timeout(
                cx.now(),
                std::time::Duration::from_secs(5),
                Box::pin(watch_task(
                    &cx,
                    &mut client,
                    &output,
                    budget,
                    &mut handle,
                    1,
                    false,
                    &cancellation,
                )),
            )
            .await
            .expect("finite retention must interrupt idle WebSocket ingress");
            assert!(result.unwrap_err().message.contains("retention expired"));
            for expected in ["server/discover", "tasks/get", "subscriptions/listen"] {
                let message = asupersync::time::timeout(
                    cx.now(),
                    std::time::Duration::from_secs(1),
                    Box::pin(peer.recv(&cx)),
                )
                .await
                .unwrap()
                .unwrap();
                let JsonRpcMessage::Request(request) = message else {
                    panic!("expected request")
                };
                assert_eq!(request.method, expected);
            }
            client.close(&cx).await.unwrap();
        });
    }

    /// Exercises the real native framing, dispatcher queue, Task handle, and
    /// CLI watch loop. A stale queued event must not consume max-events before
    /// the required authoritative read or the later terminal notification.
    #[test]
    fn websocket_task_watch_reconciles_queued_notifications() {
        RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for (notification_time, clock_regresses) in [
                    ("2026-07-28T00:00:01Z", false),
                    ("2026-07-28T00:00:02Z", false),
                    ("2026-07-28T00:00:02.000000000Z", false),
                    ("2026-07-28T02:00:02+02:00", false),
                    ("2026-07-27T19:00:02-05:00", false),
                    ("2026-07-28T00:00:02Z", true),
                ] {
                    let (client_io, peer_io) = VirtualTcpStream::pair(
                        "127.0.0.1:45251".parse().unwrap(),
                        "127.0.0.1:45252".parse().unwrap(),
                    );
                    let mut peer = AsyncWsServerTransport::from_upgraded(peer_io);
                    let capabilities = ServerDiscoverCapabilities::from_registry(
                        &ServerBehaviorRegistry::from_behaviors([
                            ServerBehavior::ToolsList,
                            ServerBehavior::SubscriptionsListen,
                        ]),
                        std::collections::BTreeMap::from([(
                            fastmcp_protocol::TASKS_EXTENSION.to_owned(),
                            json!({}),
                        )]),
                    )
                    .unwrap();
                    let discovery = ServerDiscoverResult::new(
                        capabilities,
                        ServerInfo { name: "queued-task-peer".to_owned(), version: "1".to_owned() },
                        None,
                        DiscoveryCacheHints::private_ttl_ms(0),
                    );
                    let mut discovery = json!({"jsonrpc": "2.0", "id": 1, "result": discovery});
                    discovery["result"]["supportedVersions"] = json!(["2026-07-28"]);
                    let initial = task("2026-07-28T00:00:00Z", "initial", false);
                    let authoritative = task("2026-07-28T00:00:02Z", "authoritative", false);
                    let reconciled = if clock_regresses {
                        task("2026-07-28T00:00:00Z", "authoritative after clock change", false)
                    } else {
                        authoritative.clone()
                    };
                    let mut frames = vec![
                        discovery,
                        task_response(2, &initial),
                        json!({"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged", "params": {
                            "_meta": {"io.modelcontextprotocol/subscriptionId": 3},
                            "notifications": {"taskIds": ["cli-watch-task"]},
                        }}),
                        task_notification(&task(notification_time, "queued before the read", false)),
                    ];
                    if !clock_regresses {
                        frames.push(task_notification(&authoritative));
                    }
                    frames.extend([
                        task_response(4, &authoritative),
                        task_response(5, &reconciled),
                        task_notification(&task("2026-07-28T00:00:03Z", "completed", true)),
                    ]);
                    for frame in frames {
                        peer.send(&cx, &serde_json::from_value(frame).unwrap()).await.unwrap();
                    }
                    let mut client = ClientBuilder::new()
                        .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
                        .connect_websocket_with_cx(&cx, AsyncWsClientTransport::from_upgraded(client_io))
                        .await
                        .unwrap();
                    let cancellation = McpRequestCancellation::new();
                    let mut handle = client
                        .attach_final_task(
                            &cx,
                            &cancellation,
                            fastmcp_protocol::FinalTaskId::parse("cli-watch-task").unwrap(),
                        )
                        .await
                        .unwrap();
                    let budget = TaskCommandBudget {
                        deadline: std::time::Instant::now() + std::time::Duration::from_secs(3),
                    };
                    let output = TaskOutput { json: true, budget };
                    asupersync::time::timeout(
                        cx.now(),
                        budget.remaining().unwrap(),
                        Box::pin(watch_task(
                            &cx,
                            &mut client,
                            &output,
                            budget,
                            &mut handle,
                            if clock_regresses { 3 } else { 2 },
                            false,
                            &cancellation,
                        )),
                    )
                    .await
                    .expect("queued notifications must not strand the watch")
                    .unwrap();
                    assert_eq!(serde_json::to_value(handle.task()).unwrap(), reconciled);
                    client.close(&cx).await.unwrap();
                    for (method, id) in [
                        ("server/discover", 1),
                        ("tasks/get", 2),
                        ("subscriptions/listen", 3),
                        ("tasks/get", 4),
                        ("tasks/get", 5),
                    ] {
                        let message = asupersync::time::timeout(
                            cx.now(),
                            std::time::Duration::from_secs(1),
                            Box::pin(peer.recv(&cx)),
                        )
                        .await
                        .expect("CLI must send the required reconciliation read")
                        .unwrap();
                        let JsonRpcMessage::Request(request) = message else {
                            panic!("expected native CLI request");
                        };
                        assert_eq!(request.method, method);
                        assert_eq!(request.id, Some(RequestId::Number(id)));
                    }
                }
            });
    }
}
