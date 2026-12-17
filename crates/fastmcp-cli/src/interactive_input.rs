//! Caller-owned terminal review for modern operations and explicit Task updates.
//!
//! The SDK owns the continuation ledger, opaque request state, fresh request
//! identifiers and cumulative limits. This module only displays an admitted
//! input batch and returns explicitly submitted, complete, typed answers.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::future::Future;
use std::io::IsTerminal;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use fastmcp_client::{Client, HttpClient, MrtrInputResponses, MrtrResponderFuture};
use fastmcp_core::runtime::{CallerContextFuture, with_caller_context};
use fastmcp_core::{McpError, McpRequestCancellation, McpResult};
use fastmcp_protocol::{
    CoreResult, ElicitAction, FinalEmbeddedElicitationParams, FinalEmbeddedInputRequest,
    FinalEmbeddedInputResponse, FinalInputResponses, InputRequiredResult,
};
use serde_json::{Value, json};

use super::{OperationBudget, OperationConnection};

const MAX_REVIEW_BYTES: usize = 64 * 1024;
const MAX_DRAFTS: usize = 16;
const TERMINAL_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// One explicitly selected controlling terminal, never the server's stdin or
/// inherited stderr. Every descriptor belongs to this command and is closed
/// when the operation finishes, expires, is cancelled, or is dropped.
pub(super) struct Session {
    reviewer: Arc<Reviewer>,
    interrupt: asupersync::signal::Signal,
    terminate: asupersync::signal::Signal,
}

struct Reviewer {
    terminal: File,
    identity: Value,
    budget: OperationBudget,
    #[cfg(feature = "tasks")]
    task_review: Arc<asupersync::sync::Mutex<()>>,
}

impl Session {
    /// Uses the same foreground terminal and signal lifetime for a native
    /// browser login. The identity contains only operator-selected public
    /// configuration, never an authorization URL or credential.
    pub(super) fn open_oauth(cx: &Cx, identity: Value, budget: OperationBudget) -> McpResult<Self> {
        Self::open_for_identity(cx, identity, budget)
    }

    /// Metadata, terminal approval, callback and token exchange all belong to
    /// the original command budget. Dropping this future drops the SDK's native
    /// listener and pending state; there is no detached browser or login task.
    pub(super) async fn oauth_login(
        &mut self,
        cx: &Cx,
        discovery: fastmcp_client::http_auth::discovery::OAuthDiscoveryPlan,
    ) -> McpResult<fastmcp_client::http_auth::managed::ManagedOAuthSession> {
        use fastmcp_client::http_auth::managed::{ManagedOAuthSession, OAuthSessionPolicy};
        use fastmcp_client::http_auth::oauth::{OAuthClient, OAuthError};

        let reviewer = Arc::clone(&self.reviewer);
        let cancellation = McpRequestCancellation::new();
        let login = async {
            let configuration = discovery.discover(cx).await.map_err(|_| {
                McpError::invalid_request(
                    "OAuth discovery rejected the configured resource, issuer, client or scope policy; no authorization was submitted",
                )
            })?;
            let configuration = configuration
                .with_authorization_timeout(reviewer.budget.remaining(cx)?)
                .map_err(|_| McpError::invalid_params("OAuth authorization deadline is invalid"))?;
            ManagedOAuthSession::authorize(
                cx,
                OAuthClient::new(configuration),
                OAuthSessionPolicy::default(),
                move |url| async move {
                    reviewer
                        .oauth_browser_handoff(cx, &url)
                        .await
                        .map_err(|_| OAuthError::BrowserLaunchFailed)
                },
            )
            .await
            .map_err(|_| {
                McpError::invalid_request(
                    "OAuth login was not completed; terminal approval, issuer-bound callback and token exchange are all required; no MCP action was sent",
                )
            })
        };
        self.wait(cx, &cancellation, login).await
    }

    /// Admission happens before a peer connection or child process exists.
    pub(super) fn open(
        cx: &Cx,
        connection: &OperationConnection,
        method: &'static str,
        parameters: &Value,
        budget: OperationBudget,
    ) -> McpResult<Self> {
        let endpoint = match (
            &connection.server,
            &connection.http_url,
            &connection.websocket_url,
        ) {
            (Some(server), None, None) => json!({
                "transport": "stdio",
                "executable": server,
                "arguments": connection.server_arg,
            }),
            (None, Some(url), None) => json!({"transport": "http", "url": url}),
            (None, None, Some(url)) => json!({"transport": "websocket", "url": url}),
            _ => {
                return Err(McpError::invalid_params(
                    "interactive input requires one modern stdio, HTTP or WebSocket endpoint",
                ));
            }
        };
        let identity = json!({
            "configuredServer": endpoint,
            "method": method,
            "target": parameters.get("name").or_else(|| parameters.get("uri")),
        });
        Self::open_for_identity(cx, identity, budget)
    }

    fn open_for_identity(cx: &Cx, identity: Value, budget: OperationBudget) -> McpResult<Self> {
        use rustix::fs::{Mode, OFlags};

        let caller = admit_terminal_effects(cx, budget)?;
        // A truncated identity cannot authorize a submission to an ambiguous
        // recipient. Check its complete escaped representation before contact.
        review_json(&identity)?;
        let terminal = with_caller_context(&caller, || {
            rustix::fs::open(
                "/dev/tty",
                OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
        })
        .map(File::from)
        .map_err(|_| terminal_unavailable())?;
        if !terminal.is_terminal() {
            return Err(terminal_unavailable());
        }
        require_editable_terminal(&terminal)?;
        let unavailable = |_| {
            McpError::internal_error("could not install interactive input cancellation handlers")
        };
        with_caller_context(&caller, || {
            Ok(Self {
                reviewer: Arc::new(Reviewer {
                    terminal,
                    identity,
                    budget,
                    #[cfg(feature = "tasks")]
                    task_review: Arc::new(asupersync::sync::Mutex::new(())),
                }),
                interrupt: asupersync::signal::signal(asupersync::signal::SignalKind::interrupt())
                    .map_err(unavailable)?,
                terminate: asupersync::signal::signal(asupersync::signal::SignalKind::terminate())
                    .map_err(unavailable)?,
            })
        })
    }

    /// Signals and timeouts stop the same request domain as terminal input.
    /// The caller retains its client outside this future for bounded cleanup.
    pub(super) async fn wait<T>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        future: impl Future<Output = McpResult<T>>,
    ) -> McpResult<T> {
        let caller = admit_terminal_effects(cx, self.reviewer.budget)?;
        CallerContextFuture::new(&caller, async {
            let remaining = terminal_remaining(&caller, self.reviewer.budget)?;
            let mut future = std::pin::pin!(future);
            let mut interrupt = std::pin::pin!(self.interrupt.recv());
            let mut terminate = std::pin::pin!(self.terminate.recv());
            let mut caller_cancelled = std::pin::pin!(caller.cancelled());
            let mut request_cancelled = std::pin::pin!(cancellation.cancelled());
            let waiting = std::future::poll_fn(|task_cx| {
                if let Err(error) = admit_terminal_effects(&caller, self.reviewer.budget) {
                    return Poll::Ready(Err(error));
                }
                if caller_cancelled.as_mut().poll(task_cx).is_ready()
                    || request_cancelled.as_mut().poll(task_cx).is_ready()
                {
                    return Poll::Ready(Err(McpError::request_cancelled()));
                }
                for signal in [&mut interrupt, &mut terminate] {
                    if let Poll::Ready(signal) = signal.as_mut().poll(task_cx) {
                        return Poll::Ready(Err(if signal.is_some() {
                            McpError::request_cancelled()
                        } else {
                            McpError::internal_error(
                                "interactive input cancellation handler became unavailable",
                            )
                        }));
                    }
                }
                future.as_mut().poll(task_cx)
            });
            let result = asupersync::time::timeout(caller.now(), remaining, waiting)
                .await
                .map_err(|_| OperationBudget::timeout_error())
                .and_then(std::convert::identity);
            if result.is_err() {
                cancellation.cancel();
            }
            result
        })
        .await
    }

    fn responder(
        &self,
    ) -> impl for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + use<>
    {
        let reviewer = Arc::clone(&self.reviewer);
        move |cx, input| {
            let reviewer = Arc::clone(&reviewer);
            Box::pin(async move { reviewer.respond(cx, input).await })
        }
    }

    /// Install only the explicitly selected modern input kinds. The SDK admits
    /// the whole Task batch and keeps each callback under its original owner,
    /// cancellation, retention and credential guard. Its parallel callbacks
    /// share one terminal lock, so reviews cannot interleave or consume another
    /// request's answer. Core MRTR continues to review its whole batch at once.
    #[cfg(feature = "tasks")]
    pub(super) fn task_input_handlers(
        &self,
        capabilities: &fastmcp_protocol::ClientCapabilities,
    ) -> fastmcp_client::ReverseRequestHandlers {
        let mut handlers = fastmcp_client::ReverseRequestHandlers::new();
        if capabilities.sampling.is_some() {
            let reviewer = Arc::clone(&self.reviewer);
            handlers =
                handlers.with_modern_sampling_create_message(move |cx, cancellation, params| {
                    let reviewer = Arc::clone(&reviewer);
                    Box::pin(async move {
                        reviewer
                            .respond_task_input(
                                cx,
                                &cancellation,
                                "sampling/createMessage",
                                task_sampling_parameters(params)?,
                            )
                            .await
                    })
                });
        }
        if capabilities.roots.is_some() {
            let reviewer = Arc::clone(&self.reviewer);
            handlers = handlers.with_modern_roots_list(move |cx, cancellation, params| {
                let reviewer = Arc::clone(&reviewer);
                Box::pin(async move {
                    reviewer
                        .respond_task_input(
                            cx,
                            &cancellation,
                            "roots/list",
                            serde_json::to_value(params).map_err(|_| invalid_response())?,
                        )
                        .await
                })
            });
        }
        if capabilities
            .elicitation
            .as_ref()
            .is_some_and(|elicitation| elicitation.form.is_some())
        {
            let reviewer = Arc::clone(&self.reviewer);
            handlers = handlers.with_modern_elicitation_create(move |cx, cancellation, params| {
                let reviewer = Arc::clone(&reviewer);
                Box::pin(async move {
                    reviewer
                        .respond_task_input(
                            cx,
                            &cancellation,
                            "elicitation/create",
                            serde_json::to_value(params).map_err(|_| invalid_response())?,
                        )
                        .await
                })
            });
        }
        handlers
    }

    /// Resolve initial MRTR rounds without losing a subsequent accepted Task.
    /// The caller publishes that receipt before adopting or observing a driver.
    #[cfg(feature = "tasks")]
    pub(super) async fn managed_task_call(
        &mut self,
        cx: &Cx,
        client: &mut fastmcp_client::http_auth::managed::client::ManagedHttpClient,
        cancellation: &McpRequestCancellation,
        parameters: &Value,
    ) -> McpResult<fastmcp_client::FinalToolCallOutcome> {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let limits = fastmcp_client::sse::SseLimits::with_data_lines(
            super::CLI_OUTPUT_MAX_BYTES,
            super::CLI_OUTPUT_MAX_BYTES,
            4096,
            4096,
        )
        .ok_or_else(|| McpError::internal_error("invalid interactive input SSE limits"))?;
        let operation = async {
            client
                .call_tool_final_outcome_with_async_mrtr_retry_with_cancellation(
                    cx,
                    cancellation,
                    deadline,
                    target(parameters, "name")?,
                    parameters
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    limits,
                    super::CLI_OUTPUT_MAX_BYTES,
                    respond,
                )
                .await
                .map_err(super::oauth::managed_error)
        };
        self.wait(cx, cancellation, operation).await
    }

    /// Human review and every continuation remain inside the managed client's
    /// original grant, cancellation domain and absolute command deadline.
    pub(super) async fn managed_operation(
        &mut self,
        cx: &Cx,
        client: &mut fastmcp_client::http_auth::managed::client::ManagedHttpClient,
        cancellation: &McpRequestCancellation,
        method: &'static str,
        parameters: Value,
    ) -> McpResult<CoreResult> {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let limits = fastmcp_client::sse::SseLimits::with_data_lines(
            super::CLI_OUTPUT_MAX_BYTES,
            super::CLI_OUTPUT_MAX_BYTES,
            4096,
            4096,
        )
        .ok_or_else(|| McpError::internal_error("invalid interactive input SSE limits"))?;
        let operation = async {
            let result = match method {
                "tools/call" => {
                    client
                        .call_tool_with_async_mrtr_retry_with_cancellation(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            parameters
                                .get("arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({})),
                            limits,
                            super::CLI_OUTPUT_MAX_BYTES,
                            respond,
                        )
                        .await
                }
                "resources/read" => {
                    client
                        .read_resource_with_async_mrtr_retry_with_cancellation(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "uri")?,
                            limits,
                            super::CLI_OUTPUT_MAX_BYTES,
                            respond,
                        )
                        .await
                }
                "prompts/get" => {
                    client
                        .get_prompt_with_async_mrtr_retry_with_cancellation(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            prompt_arguments(&parameters)?,
                            limits,
                            super::CLI_OUTPUT_MAX_BYTES,
                            respond,
                        )
                        .await
                }
                _ => return Err(invalid_operation()),
            };
            result
                .map(CoreResult::Final)
                .map_err(super::oauth::managed_error)
        };
        self.wait(cx, cancellation, operation).await
    }

    pub(super) async fn stdio_operation(
        &mut self,
        cx: &Cx,
        client: &mut Client,
        cancellation: &McpRequestCancellation,
        method: &'static str,
        parameters: Value,
    ) -> McpResult<CoreResult> {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let operation = async {
            let result = match method {
                "tools/call" => {
                    client
                        .call_tool_with_async_mrtr_retry_with_cx(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            parameters
                                .get("arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({})),
                            respond,
                        )
                        .await
                }
                "resources/read" => {
                    client
                        .read_resource_with_async_mrtr_retry_with_cx(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "uri")?,
                            respond,
                        )
                        .await
                }
                "prompts/get" => {
                    client
                        .get_prompt_with_async_mrtr_retry_with_cx(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            prompt_arguments(&parameters)?,
                            respond,
                        )
                        .await
                }
                _ => return Err(invalid_operation()),
            };
            result.map_err(|error| {
                super::operation_failure(error, "interactive MCP stdio operation failed")
            })
        };
        self.wait(cx, cancellation, operation).await
    }

    #[cfg(feature = "websocket-experimental")]
    pub(super) async fn websocket_operation<IO>(
        &mut self,
        cx: &Cx,
        client: &mut fastmcp_client::WebSocketClient<IO>,
        cancellation: &McpRequestCancellation,
        method: &'static str,
        parameters: Value,
    ) -> McpResult<CoreResult>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
    {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let operation = async {
            let result = match method {
                "tools/call" => {
                    client
                        .call_tool_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            parameters
                                .get("arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({})),
                            respond,
                        )
                        .await
                }
                "resources/read" => {
                    client
                        .read_resource_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "uri")?,
                            respond,
                        )
                        .await
                }
                "prompts/get" => {
                    client
                        .get_prompt_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            prompt_arguments(&parameters)?,
                            respond,
                        )
                        .await
                }
                _ => return Err(invalid_operation()),
            };
            result.map(CoreResult::Final).map_err(|error| {
                super::operation_failure(error, "interactive MCP WebSocket operation failed")
            })
        };
        self.wait(cx, cancellation, operation).await
    }

    pub(super) async fn http_operation(
        &mut self,
        cx: &Cx,
        client: &mut HttpClient,
        cancellation: &McpRequestCancellation,
        method: &'static str,
        parameters: Value,
    ) -> McpResult<CoreResult> {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let limits = fastmcp_client::sse::SseLimits::with_data_lines(
            super::CLI_OUTPUT_MAX_BYTES,
            super::CLI_OUTPUT_MAX_BYTES,
            4096,
            4096,
        )
        .ok_or_else(|| McpError::internal_error("invalid interactive input SSE limits"))?;
        let operation = async {
            let result = match method {
                "tools/call" => {
                    client
                        .call_tool_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            parameters
                                .get("arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({})),
                            limits,
                            super::CLI_OUTPUT_MAX_BYTES,
                            respond,
                        )
                        .await
                }
                "resources/read" => {
                    client
                        .read_resource_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "uri")?,
                            limits,
                            super::CLI_OUTPUT_MAX_BYTES,
                            respond,
                        )
                        .await
                }
                "prompts/get" => {
                    client
                        .get_prompt_with_async_mrtr_retry(
                            cx,
                            cancellation,
                            deadline,
                            target(&parameters, "name")?,
                            prompt_arguments(&parameters)?,
                            limits,
                            super::CLI_OUTPUT_MAX_BYTES,
                            respond,
                        )
                        .await
                }
                _ => return Err(invalid_operation()),
            };
            result.map(CoreResult::Final).map_err(|error| {
                use fastmcp_client::http_executor::{
                    ClientHttpConnectionError, ModernHttpMrtrError,
                };
                match error {
                    fastmcp_client::HttpClientError::CoreResult(error)
                    | fastmcp_client::HttpClientError::Connection(
                        ClientHttpConnectionError::Mrtr(ModernHttpMrtrError::Driver(error)),
                    ) => super::operation_failure(error, "interactive MCP HTTP operation failed"),
                    _ => McpError::internal_error("interactive MCP HTTP operation failed"),
                }
            })
        };
        self.wait(cx, cancellation, operation).await
    }
}

/// Review and submit one current Task input batch on its original connection.
/// Terminal admission precedes credentials, subprocess creation and sockets.
#[cfg(feature = "tasks")]
pub(super) async fn task_update(
    cx: &Cx,
    connection: &super::TaskConnection,
    task_id: fastmcp_protocol::FinalTaskId,
    budget: super::TaskCommandBudget,
) -> McpResult<()> {
    let endpoint = match (
        &connection.server,
        &connection.http_url,
        &connection.websocket_url,
    ) {
        (Some(server), None, None) => json!({
            "transport": "stdio",
            "executable": server,
            "arguments": connection.server_arg,
        }),
        (None, Some(url), None) => json!({"transport": "http", "url": url}),
        (None, None, Some(url)) => json!({"transport": "websocket", "url": url}),
        _ => {
            return Err(McpError::invalid_params(
                "interactive Task update requires one endpoint",
            ));
        }
    };
    let operation_budget = OperationBudget {
        deadline: budget.deadline,
    };
    let identity = json!({
        "configuredServer": endpoint,
        "method": "tasks/update",
        "taskId": task_id.as_str(),
    });
    let mut interaction = Session::open_for_identity(cx, identity, operation_budget)?;
    let output = super::TaskOutput::new(connection, budget);
    let cancellation = McpRequestCancellation::new();
    if let Some(url) = connection.websocket_url.as_deref() {
        #[cfg(feature = "websocket-experimental")]
        return super::websocket::interactive_task_update(
            cx,
            url,
            connection.bearer_token_file.as_deref(),
            &output,
            budget,
            task_id,
            &mut interaction,
            &cancellation,
        )
        .await;
        #[cfg(not(feature = "websocket-experimental"))]
        {
            let _ = url;
            return Err(McpError::invalid_params(
                "interactive WebSocket Task updates require websocket-experimental",
            ));
        }
    }
    if let Some(server) = connection.server.as_deref() {
        if connection.bearer_token_file.is_some() {
            return Err(McpError::invalid_params(
                "--bearer-token-file requires HTTPS or WSS",
            ));
        }
        let remaining = operation_budget.remaining(cx)?;
        let args = connection
            .server_arg
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let builder =
            super::client_builder_for_protocol_policy(super::CliProtocolPolicy::ModernOnly)?
                .owned_process_group(true)
                .auto_initialize(true)
                .connection_retry_policy(
                    1,
                    Duration::ZERO,
                    remaining.min(Duration::from_secs(120)),
                )?
                .request_timeout_policy(OperationBudget::request_policy(remaining)?);
        let connect = async {
            builder
                .connect_stdio_with_cx(cx, server, &args)
                .await
                .map_err(|error| {
                    super::operation_failure(
                        error,
                        "could not establish the interactive Task connection",
                    )
                })
        };
        let mut client = interaction.wait(cx, &cancellation, connect).await?;
        let outcome = interaction
            .task_update_with_stdio(cx, &mut client, &cancellation, &output, budget, task_id)
            .await;
        return super::finish_inspect_acquisition_async(outcome, client.close_with_cx(cx)).await;
    }
    let plan = super::http_inspect_protocol_plan(
        connection.http_url.as_deref(),
        None,
        None,
        super::CliProtocolPolicy::ModernOnly,
    )?;
    let builder = super::http_client_builder(plan, connection.bearer_token_file.as_deref())?
        .request_timeout_policy(OperationBudget::request_policy(
            operation_budget.remaining(cx)?,
        )?);
    let connect = async {
        builder
            .connect_http_client_with_cx(cx)
            .await
            .map_err(task_http_failure)
    };
    let mut client = interaction.wait(cx, &cancellation, connect).await?;
    interaction
        .task_update_with_http(cx, &mut client, &cancellation, &output, budget, task_id)
        .await
}

#[cfg(feature = "tasks")]
impl Session {
    /// Creation and input driving retain one process, request allocator and
    /// absolute command budget. An admitted receipt is published before any
    /// later cancellation, retention or handle-validation failure.
    pub(super) async fn stdio_task_operation(
        &mut self,
        cx: &Cx,
        client: &mut Client,
        cancellation: &McpRequestCancellation,
        connection: &OperationConnection,
        parameters: Value,
        mode: super::CallTaskMode,
    ) -> McpResult<Option<CoreResult>> {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let creation = async {
            Box::pin(
                client.call_tool_final_outcome_with_async_mrtr_retry_with_cx(
                    cx,
                    cancellation,
                    deadline,
                    target(&parameters, "name")?,
                    parameters
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    respond,
                ),
            )
            .await
            .map_err(|error| {
                super::operation_failure(
                    error,
                    "interactive Task creation failed; no action was retried",
                )
            })
        };
        let created = self.wait(cx, cancellation, creation).await?;
        let task = match super::prepare_task_call_result(connection, created, mode)? {
            super::TaskCallResult::Core(result) => return Ok(Some(result)),
            super::TaskCallResult::Published => return Ok(None),
            super::TaskCallResult::Observe(task) => task,
        };
        if !matches!(
            task.task(),
            fastmcp_protocol::tasks_extension::Task::Working(_)
                | fastmcp_protocol::tasks_extension::Task::InputRequired { .. }
        ) {
            return super::emitted_operation_task_outcome(task.task()).map(|()| None);
        }
        let remaining = self.reviewer.budget.remaining(cx)?;
        client.set_request_timeout_policy(OperationBudget::request_policy(remaining)?)?;
        let mut driver = task.into_driver(super::operation_task_drive_policy(remaining)?);
        let outcome = self
            .wait(cx, cancellation, async {
                driver
                    .drive_with_stdio(cx, client, cancellation)
                    .await
                    .map_err(|error| {
                        super::operation_failure(
                            error,
                            "interactive Task observation stopped; no action was retried",
                        )
                    })
            })
            .await;
        super::finish_operation_task_wait(connection, driver.task(), outcome)?;
        Ok(None)
    }

    pub(super) async fn http_task_operation(
        &mut self,
        cx: &Cx,
        client: &mut HttpClient,
        cancellation: &McpRequestCancellation,
        connection: &OperationConnection,
        parameters: Value,
        mode: super::CallTaskMode,
    ) -> McpResult<Option<CoreResult>> {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let limits = fastmcp_client::sse::SseLimits::with_data_lines(
            super::CLI_OUTPUT_MAX_BYTES,
            super::CLI_OUTPUT_MAX_BYTES,
            4096,
            4096,
        )
        .ok_or_else(|| McpError::internal_error("invalid interactive input SSE limits"))?;
        let creation = async {
            Box::pin(
                client.call_tool_final_outcome_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    target(&parameters, "name")?,
                    parameters
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    limits,
                    super::CLI_OUTPUT_MAX_BYTES,
                    respond,
                ),
            )
            .await
            .map_err(super::http_task_observation_failure)
        };
        let created = self.wait(cx, cancellation, creation).await?;
        let task = match super::prepare_task_call_result(connection, created, mode)? {
            super::TaskCallResult::Core(result) => return Ok(Some(result)),
            super::TaskCallResult::Published => return Ok(None),
            super::TaskCallResult::Observe(task) => task,
        };
        if !matches!(
            task.task(),
            fastmcp_protocol::tasks_extension::Task::Working(_)
                | fastmcp_protocol::tasks_extension::Task::InputRequired { .. }
        ) {
            return super::emitted_operation_task_outcome(task.task()).map(|()| None);
        }
        let policy = super::operation_task_drive_policy(self.reviewer.budget.remaining(cx)?)?
            .with_http_poll_recovery(super::MAX_HTTP_TASK_POLL_RETRIES);
        let mut driver = task.into_driver(policy);
        let outcome = self
            .wait(cx, cancellation, async {
                driver
                    .drive(cx, client, cancellation)
                    .await
                    .map_err(super::http_task_observation_failure)
            })
            .await;
        super::finish_operation_task_wait(connection, driver.task(), outcome)?;
        Ok(None)
    }

    #[cfg(feature = "websocket-experimental")]
    pub(super) async fn websocket_task_operation<IO>(
        &mut self,
        cx: &Cx,
        client: &mut fastmcp_client::WebSocketClient<IO>,
        cancellation: &McpRequestCancellation,
        connection: &OperationConnection,
        parameters: Value,
        mode: super::CallTaskMode,
    ) -> McpResult<Option<CoreResult>>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
    {
        let respond = self.responder();
        let deadline = self.reviewer.budget.deadline;
        let creation = async {
            Box::pin(
                client.call_tool_final_outcome_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    target(&parameters, "name")?,
                    parameters
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    respond,
                ),
            )
            .await
            .map_err(|error| {
                super::operation_failure(
                    error,
                    "interactive Task creation failed; no action was retried",
                )
            })
        };
        let created = self.wait(cx, cancellation, creation).await?;
        let task = match super::prepare_task_call_result(connection, created, mode)? {
            super::TaskCallResult::Core(result) => return Ok(Some(result)),
            super::TaskCallResult::Published => return Ok(None),
            super::TaskCallResult::Observe(task) => task,
        };
        if !matches!(
            task.task(),
            fastmcp_protocol::tasks_extension::Task::Working(_)
                | fastmcp_protocol::tasks_extension::Task::InputRequired { .. }
        ) {
            return super::emitted_operation_task_outcome(task.task()).map(|()| None);
        }
        let mut driver = task.into_driver(super::operation_task_drive_policy(
            self.reviewer.budget.remaining(cx)?,
        )?);
        let outcome = self
            .wait(cx, cancellation, async {
                driver
                    .drive_with_websocket(cx, client, cancellation)
                    .await
                    .map_err(|error| {
                        super::operation_failure(
                            error,
                            "interactive Task observation stopped; no action was retried",
                        )
                    })
            })
            .await;
        super::finish_operation_task_wait(connection, driver.task(), outcome)?;
        Ok(None)
    }

    /// OAuth login and Task input share this terminal, cancellation domain and
    /// original command deadline. The SDK owns credential renewal and the one
    /// explicit update; its acknowledgement never becomes a terminal snapshot.
    pub(super) async fn task_update_with_managed_http(
        &mut self,
        cx: &Cx,
        client: &mut fastmcp_client::http_auth::managed::client::ManagedHttpClient,
        cancellation: &McpRequestCancellation,
        output: &super::TaskOutput,
        budget: super::TaskCommandBudget,
        task_id: fastmcp_protocol::FinalTaskId,
    ) -> McpResult<()> {
        let reviewer = Arc::clone(&self.reviewer);
        let operation = async {
            let task = client
                .get_task_final_with_cancellation(cx, cancellation, task_id.clone())
                .await
                .map_err(super::oauth::managed_error)?
                .task;
            let mut clock = super::task_poll::WatchClock::new(budget);
            let inputs = clock
                .until(cx, &task, reviewer.respond_task(cx, &task_id, &task))
                .await??;
            let result = clock
                .until(
                    cx,
                    &task,
                    client.update_task_final_with_cancellation(cx, cancellation, &task, inputs),
                )
                .await?
                .map_err(super::oauth::managed_error)?;
            output.write_event(cx, "update-acknowledged", &result)
        };
        self.wait(cx, cancellation, operation).await
    }

    async fn task_update_with_stdio(
        &mut self,
        cx: &Cx,
        client: &mut Client,
        cancellation: &McpRequestCancellation,
        output: &super::TaskOutput,
        budget: super::TaskCommandBudget,
        task_id: fastmcp_protocol::FinalTaskId,
    ) -> McpResult<()> {
        let reviewer = Arc::clone(&self.reviewer);
        let operation = async {
            client.set_request_timeout_policy(OperationBudget::request_policy(
                reviewer.budget.remaining(cx)?,
            )?)?;
            let task = client
                .get_task_final_with_cx(cx, cancellation, task_id.clone())
                .await
                .map_err(|error| super::operation_failure(error, "interactive Task read failed"))?
                .task;
            let mut clock = super::task_poll::WatchClock::new(budget);
            let inputs = clock
                .until(cx, &task, reviewer.respond_task(cx, &task_id, &task))
                .await??;
            let remaining = clock.remaining(cx, &task)?;
            client.set_request_timeout_policy(OperationBudget::request_policy(remaining)?)?;
            let result = asupersync::time::timeout(
                cx.now(),
                remaining,
                client.update_task_final_with_cx(cx, cancellation, &task, inputs),
            )
            .await
            .map_err(|_| task_update_timeout())?
            .map_err(|error| {
                super::operation_failure(
                    error,
                    "interactive Task update failed; no update was retried",
                )
            })?;
            output.write_event(cx, "update-acknowledged", &result)
        };
        self.wait(cx, cancellation, operation).await
    }

    async fn task_update_with_http(
        &mut self,
        cx: &Cx,
        client: &mut HttpClient,
        cancellation: &McpRequestCancellation,
        output: &super::TaskOutput,
        budget: super::TaskCommandBudget,
        task_id: fastmcp_protocol::FinalTaskId,
    ) -> McpResult<()> {
        let reviewer = Arc::clone(&self.reviewer);
        let operation = async {
            let mut handle = client
                .attach_final_task(cx, task_id.clone())
                .await
                .map_err(task_http_failure)?;
            let mut clock = super::task_poll::WatchClock::new(budget);
            let inputs = clock
                .until(
                    cx,
                    handle.task(),
                    reviewer.respond_task(cx, &task_id, handle.task()),
                )
                .await??;
            let remaining = clock.remaining(cx, handle.task())?;
            let result = asupersync::time::timeout(
                cx.now(),
                remaining,
                handle.resume_input(cx, client, inputs),
            )
            .await
            .map_err(|_| task_update_timeout())?
            .map_err(task_http_failure)?;
            output.write_event(cx, "update-acknowledged", &result)
        };
        self.wait(cx, cancellation, operation).await
    }

    #[cfg(feature = "websocket-experimental")]
    pub(super) async fn task_update_with_websocket<IO>(
        &mut self,
        cx: &Cx,
        client: &mut fastmcp_client::WebSocketClient<IO>,
        cancellation: &McpRequestCancellation,
        output: &super::TaskOutput,
        budget: super::TaskCommandBudget,
        task_id: fastmcp_protocol::FinalTaskId,
    ) -> McpResult<()>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
    {
        let reviewer = Arc::clone(&self.reviewer);
        let operation = async {
            let mut handle = client
                .attach_final_task(cx, cancellation, task_id.clone())
                .await
                .map_err(|error| super::operation_failure(error, "interactive Task read failed"))?;
            let mut clock = super::task_poll::WatchClock::new(budget);
            let inputs = clock
                .until(
                    cx,
                    handle.task(),
                    reviewer.respond_task(cx, &task_id, handle.task()),
                )
                .await??;
            let remaining = clock.remaining(cx, handle.task())?;
            let result = asupersync::time::timeout(
                cx.now(),
                remaining,
                handle.resume_input_with_websocket(cx, client, cancellation, inputs),
            )
            .await
            .map_err(|_| task_update_timeout())?
            .map_err(|error| {
                super::operation_failure(
                    error,
                    "interactive Task update failed; no update was retried",
                )
            })?;
            output.write_event(cx, "update-acknowledged", &result)
        };
        self.wait(cx, cancellation, operation).await
    }
}

#[cfg(feature = "tasks")]
fn task_http_failure(error: fastmcp_client::HttpClientError) -> McpError {
    match error {
        fastmcp_client::HttpClientError::CoreResult(cause) => super::operation_failure(
            cause,
            "interactive Task request failed; no update was retried",
        ),
        _ => {
            McpError::internal_error("interactive Task HTTP request failed; no update was retried")
        }
    }
}

#[cfg(feature = "tasks")]
fn task_update_timeout() -> McpError {
    McpError::internal_error(
        "Task input update reached its command or retention deadline; submission may have occurred and was not retried",
    )
}

fn target<'a>(parameters: &'a Value, field: &str) -> McpResult<&'a str> {
    parameters
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(invalid_operation)
}

fn prompt_arguments(parameters: &Value) -> McpResult<HashMap<String, String>> {
    serde_json::from_value(
        parameters
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({})),
    )
    .map_err(|_| invalid_operation())
}

fn invalid_operation() -> McpError {
    McpError::invalid_params(
        "interactive input supports only modern tool, resource and prompt operations",
    )
}

fn terminal_unavailable() -> McpError {
    McpError::invalid_params(
        "--interactive-input requires an attached Unix controlling terminal; no server was contacted",
    )
}

impl Reviewer {
    async fn oauth_browser_handoff(
        &self,
        cx: &Cx,
        url: &fastmcp_client::CanonicalHttpUrl,
    ) -> McpResult<()> {
        admit_terminal_effects(cx, self.budget)?;
        // This URL was generated by the SDK only after endpoint discovery and
        // contains one pending state and PKCE challenge. It belongs only on the
        // explicitly selected terminal, never in logs, errors or JSON output.
        if url.scheme() != "https"
            || url.has_userinfo()
            || url.fragment().is_some()
            || url.as_str().len() > MAX_REVIEW_BYTES / 2
            || !url
                .as_bytes()
                .iter()
                .all(|byte| (0x21..=0x7e).contains(byte))
        {
            return Err(McpError::invalid_request(
                "OAuth browser URL failed admission",
            ));
        }
        let origin = match url.port() {
            Some(port) => format!("https://{}:{port}", url.host()),
            None => format!("https://{}", url.host()),
        };
        let review = review_json(&json!({
            "authorization": self.identity,
            "authorizationOrigin": origin,
        }))?;
        self.write(
            cx,
            "\nOAuth authorization review. Configuration below is inert JSON.\n",
        )
        .await?;
        self.write(cx, &review).await?;
        self.write(cx, "\nType yes to receive a private browser authorization URL, or no to stop.\nThe browser owns login and consent. Never enter credentials in this terminal.\n").await?;
        self.discard_pending_input(cx)?;
        self.write(cx, "oauth-authorize> ").await?;
        if self.read_line(cx).await? != b"yes" {
            return Err(McpError::request_cancelled());
        }
        admit_terminal_effects(cx, self.budget)?;
        require_editable_terminal(&self.terminal)?;
        self.write(
            cx,
            "\nOpen this URL in your browser to authorize this one command:\n",
        )
        .await?;
        self.write(cx, url.as_str()).await?;
        self.write(
            cx,
            "\nWaiting for the local browser callback. Ctrl-C cancels this command.\n",
        )
        .await
    }

    /// The synthetic key is only the local terminal answer field. The SDK
    /// retains the actual Task input key, exact descriptor and one-shot update
    /// authority; this review never reconstructs a Task or its input ledger.
    #[cfg(feature = "tasks")]
    async fn respond_task_input<T: serde::de::DeserializeOwned>(
        &self,
        cx: &Cx,
        cancellation: &fastmcp_client::ReverseRequestCancellation,
        method: &'static str,
        parameters: Value,
    ) -> McpResult<T> {
        cancellation.checkpoint()?;
        admit_terminal_effects(cx, self.budget)?;
        // An owned guard is Send and is released if the SDK drops this pending
        // callback. Waiting for the same terminal never creates a new budget.
        let _review = asupersync::sync::OwnedMutexGuard::lock(Arc::clone(&self.task_review), cx)
            .await
            .map_err(|error| match error {
                asupersync::sync::LockError::Cancelled => McpError::request_cancelled(),
                _ => McpError::internal_error("interactive Task review lock became unavailable"),
            })?;
        cancellation.checkpoint()?;
        admit_terminal_effects(cx, self.budget)?;
        let values = json!({"input": {"method": method, "params": parameters}});
        let encoded = serde_json::to_string(&values).map_err(|_| invalid_response())?;
        let fastmcp_protocol::ExactJsonValue::Object(requests) =
            fastmcp_protocol::parse_exact_json(&encoded).map_err(|_| invalid_response())?
        else {
            return Err(invalid_response());
        };
        let input =
            InputRequiredResult::new(Some(requests), None, fastmcp_protocol::ResultMeta::empty())
                .map_err(|_| invalid_response())?;
        let mut responses = self.respond(cx, &input).await?;
        cancellation.checkpoint()?;
        admit_terminal_effects(cx, self.budget)?;
        serde_json::from_value(responses.remove("input").ok_or_else(invalid_response)?)
            .map_err(|_| invalid_response())
    }

    #[cfg(feature = "tasks")]
    async fn respond_task(
        &self,
        cx: &Cx,
        expected: &fastmcp_protocol::FinalTaskId,
        task: &fastmcp_protocol::tasks_extension::Task,
    ) -> McpResult<fastmcp_protocol::TaskInputResponses> {
        if &task.base().task_id != expected {
            return Err(McpError::invalid_request(
                "Task update returned a different task identity",
            ));
        }
        let fastmcp_protocol::tasks_extension::Task::InputRequired { input_requests, .. } = task
        else {
            return Err(McpError::invalid_request(
                "interactive Task update requires a current input_required snapshot; nothing was submitted",
            ));
        };
        if input_requests.is_empty() {
            return Err(McpError::invalid_request(
                "Task has no outstanding input requests",
            ));
        }
        // Reuse complete key/kind and form admission without inventing or
        // transmitting core continuation state. The original Task remains the
        // SDK's update authority and is never reconstructed from this UI view.
        let encoded = serde_json::to_string(input_requests).map_err(|_| invalid_response())?;
        let fastmcp_protocol::ExactJsonValue::Object(requests) =
            fastmcp_protocol::parse_exact_json(&encoded).map_err(|_| invalid_response())?
        else {
            return Err(invalid_response());
        };
        let input =
            InputRequiredResult::new(Some(requests), None, fastmcp_protocol::ResultMeta::empty())
                .map_err(|_| invalid_response())?;
        let responses = self.respond(cx, &input).await?;
        serde_json::from_value(serde_json::to_value(responses).map_err(|_| invalid_response())?)
            .map_err(|_| invalid_response())
    }

    async fn respond(&self, cx: &Cx, input: &InputRequiredResult) -> McpResult<MrtrInputResponses> {
        admit_terminal_effects(cx, self.budget)?;
        let Some(requests) = input.input_requests() else {
            // State-only rounds carry no user data. The SDK alone retains and
            // echoes their state and admits their cumulative round budget.
            return Ok(MrtrInputResponses::new());
        };
        let mut values = serde_json::Map::new();
        for member in requests.members() {
            values.insert(
                member.name.clone(),
                fastmcp_protocol::exact_json_to_serde(&member.value)
                    .map_err(|_| invalid_response())?,
            );
        }
        let values = Value::Object(values);
        let typed = admit_requests(&values)?;
        let document = json!({
            "operation": self.identity,
            "inputRequests": values,
        });
        let document = review_json(&document)?;
        self.write(cx, "\nMCP input review. Peer text below is inert JSON.\n")
            .await?;
        self.write(cx, &document).await?;
        self.write(cx, "\nEnter a complete JSON answer map keyed by every input request ID.\nReview all values before pressing Enter: Enter submits them to this server.\nElicitation may be declined with {\"action\":\"decline\"}, or cancelled with {\"action\":\"cancel\"}; omit content for either action.\nNo roots are read, model is called, or URL is opened automatically. Never enter credentials.\nUse /cancel to stop the entire operation without another continuation.\n").await?;
        self.discard_pending_input(cx)?;
        for _ in 0..MAX_DRAFTS {
            self.write(cx, "inputResponses> ").await?;
            let bytes = self.read_line(cx).await?;
            admit_terminal_effects(cx, self.budget)?;
            require_editable_terminal(&self.terminal)?;
            if bytes == b"/cancel" {
                return Err(McpError::request_cancelled());
            }
            match admit_responses(input, &typed, &bytes) {
                Ok(responses) => {
                    admit_terminal_effects(cx, self.budget)?;
                    return Ok(responses);
                }
                Err(_) => self.write(cx, "Answer rejected locally: use one duplicate-free JSON object covering every request with its correct response kind. Accepted form content must match its requested schema and contain only requested fields. Nothing was submitted; edit and try again, or /cancel.\n").await?,
            }
        }
        Err(McpError::invalid_params(
            "interactive input exceeded its bounded correction attempts; no further continuation was submitted",
        ))
    }

    async fn pause(&self, cx: &Cx) -> McpResult<()> {
        let caller = admit_terminal_effects(cx, self.budget)?;
        let remaining = terminal_remaining(&caller, self.budget)?;
        CallerContextFuture::new(
            &caller,
            asupersync::time::sleep(caller.now(), remaining.min(TERMINAL_POLL_INTERVAL)),
        )
        .await;
        admit_terminal_effects(cx, self.budget)?;
        Ok(())
    }

    /// Flush even incomplete canonical input after the complete review has
    /// been written. A nonblocking read alone cannot see such partial lines.
    /// This also prevents a pasted answer for a reused key from approving an
    /// as-yet-unseen batch. No terminal mode or process descriptor is changed.
    fn discard_pending_input(&self, cx: &Cx) -> McpResult<()> {
        admit_terminal_effects(cx, self.budget)?;
        require_editable_terminal(&self.terminal)?;
        for _ in 0..MAX_DRAFTS {
            admit_terminal_effects(cx, self.budget)?;
            require_foreground_terminal(&self.terminal)?;
            match rustix::termios::tcflush(&self.terminal, rustix::termios::QueueSelector::IFlush) {
                Ok(()) => return Ok(()),
                Err(rustix::io::Errno::INTR) => {}
                Err(_) => {
                    return Err(McpError::internal_error(
                        "could not admit interactive terminal input",
                    ));
                }
            }
        }
        Err(McpError::internal_error(
            "interactive terminal input flush was repeatedly interrupted",
        ))
    }

    async fn write(&self, cx: &Cx, text: &str) -> McpResult<()> {
        if text.len() > MAX_REVIEW_BYTES {
            return Err(review_too_large());
        }
        let mut bytes = text.as_bytes();
        while !bytes.is_empty() {
            admit_terminal_effects(cx, self.budget)?;
            require_foreground_terminal(&self.terminal)?;
            match rustix::io::write(&self.terminal, bytes) {
                Ok(0) => {
                    return Err(McpError::internal_error(
                        "interactive terminal stopped accepting output",
                    ));
                }
                Ok(written) => bytes = &bytes[written..],
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::AGAIN) => self.pause(cx).await?,
                Err(_) => {
                    return Err(McpError::internal_error(
                        "could not write complete interactive input review",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn read_line(&self, cx: &Cx) -> McpResult<Vec<u8>> {
        let mut line = Vec::new();
        // Read only the current line. The next round discards anything still
        // queued by the terminal before displaying its new input requests.
        loop {
            admit_terminal_effects(cx, self.budget)?;
            require_foreground_terminal(&self.terminal)?;
            let mut byte = [0_u8; 1];
            match rustix::io::read(&self.terminal, &mut byte) {
                Ok(0) => return Err(McpError::request_cancelled()),
                Ok(_) if byte[0] == b'\n' => {
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(line);
                }
                Ok(_) => {
                    if line.len() >= MAX_REVIEW_BYTES {
                        return Err(review_too_large());
                    }
                    line.push(byte[0]);
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::AGAIN) => self.pause(cx).await?,
                Err(_) => return Err(McpError::internal_error("could not read interactive input")),
            }
        }
    }
}

/// The SDK adds request-only metadata when adapting embedded sampling into
/// its Host callback type. Reconstruct the embedded shape for local review;
/// the authoritative Task descriptor and key remain untouched in the driver.
#[cfg(feature = "tasks")]
fn task_sampling_parameters(
    params: fastmcp_protocol::FinalCreateMessageParams,
) -> McpResult<Value> {
    serde_json::to_value(fastmcp_protocol::FinalEmbeddedCreateMessageParams {
        messages: params.messages,
        max_tokens: params.max_tokens,
        system_prompt: params.system_prompt,
        temperature: params.temperature,
        stop_sequences: params.stop_sequences,
        model_preferences: params.model_preferences,
        include_context: params.include_context,
        metadata: params.metadata,
        tools: params.tools,
        tool_choice: params.tool_choice,
    })
    .map_err(|_| invalid_response())
}

fn admit_requests(values: &Value) -> McpResult<BTreeMap<String, FinalEmbeddedInputRequest>> {
    let requests: BTreeMap<String, FinalEmbeddedInputRequest> =
        serde_json::from_value(values.clone()).map_err(|_| {
            McpError::invalid_request("interactive input descriptors failed typed admission")
        })?;
    for request in requests.values() {
        match request {
            FinalEmbeddedInputRequest::Elicitation(FinalEmbeddedElicitationParams::Form(form)) => {
                if sensitive_schema_annotation(form.requested_schema.schema())
                    || form
                        .requested_schema
                        .schema()
                        .get("properties")
                        .and_then(Value::as_object)
                        .is_some_and(|fields| {
                            fields.iter().any(|(name, field)| {
                                fastmcp_console::console::is_credential_key(name)
                                    || sensitive_schema_annotation(field)
                            })
                        })
                    || sensitive_text(&form.message)
                {
                    return Err(McpError::invalid_request(
                        "interactive form policy refuses requests for credentials or secrets",
                    ));
                }
            }
            FinalEmbeddedInputRequest::Elicitation(FinalEmbeddedElicitationParams::Url(_)) => {
                return Err(McpError::invalid_request(
                    "interactive input does not advertise or resolve URL elicitation",
                ));
            }
            FinalEmbeddedInputRequest::Sampling(_) | FinalEmbeddedInputRequest::Roots(_) => {}
        }
    }
    Ok(requests)
}

fn sensitive_schema_annotation(schema: &Value) -> bool {
    schema.get("writeOnly").and_then(Value::as_bool) == Some(true)
        || ["title", "description", "format"].iter().any(|key| {
            schema
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(sensitive_text)
        })
}

fn sensitive_text(value: &str) -> bool {
    let words = value
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    words.iter().any(|word| {
        matches!(
            word.to_ascii_lowercase().as_str(),
            "password"
                | "passphrase"
                | "credential"
                | "credentials"
                | "secret"
                | "secrets"
                | "token"
                | "tokens"
        )
    }) || words
        .windows(2)
        .any(|words| matches!(words[0].as_str(), "private" | "api") && words[1] == "key")
        || fastmcp_console::console::is_credential_key(value)
}

fn admit_responses(
    input: &InputRequiredResult,
    requests: &BTreeMap<String, FinalEmbeddedInputRequest>,
    bytes: &[u8],
) -> McpResult<MrtrInputResponses> {
    fastmcp_protocol::admit_raw_jsonrpc_document(bytes, MAX_REVIEW_BYTES)
        .map_err(|_| invalid_response())?;
    let responses: FinalInputResponses =
        serde_json::from_slice(bytes).map_err(|_| invalid_response())?;
    responses
        .validate_against_input_required(input)
        .map_err(|_| invalid_response())?;
    for (key, response) in responses.entries() {
        let request = requests.get(key).ok_or_else(invalid_response)?;
        if let (
            FinalEmbeddedInputRequest::Elicitation(FinalEmbeddedElicitationParams::Form(form)),
            FinalEmbeddedInputResponse::Elicitation(answer),
        ) = (request, response)
            && answer.action == ElicitAction::Accept
        {
            let content = answer.content.as_ref().ok_or_else(invalid_response)?;
            let properties = form
                .requested_schema
                .schema()
                .get("properties")
                .and_then(Value::as_object);
            if content
                .keys()
                .any(|key| !properties.is_some_and(|properties| properties.contains_key(key)))
            {
                return Err(invalid_response());
            }
            form.requested_schema
                .validate(&serde_json::to_value(content).map_err(|_| invalid_response())?)
                .map_err(|_| invalid_response())?;
        }
        if let FinalEmbeddedInputResponse::Roots(roots) = response {
            for root in &roots.roots {
                if !root.uri.starts_with("file://")
                    || fastmcp_protocol::common_types::AbsoluteUri::parse(&root.uri).is_err()
                {
                    return Err(invalid_response());
                }
            }
        }
    }
    serde_json::from_slice(bytes).map_err(|_| invalid_response())
}

fn invalid_response() -> McpError {
    McpError::invalid_params(
        "interactive input responses failed complete typed and privacy admission",
    )
}

fn admit_terminal_effects(cx: &Cx, budget: OperationBudget) -> McpResult<Cx> {
    with_caller_context(cx, || {
        let caller = Cx::current()
            .ok_or_else(|| McpError::internal_error("interactive caller context is unavailable"))?;
        budget.remaining(&caller)?;
        if !caller.capabilities().io
            || !caller.capabilities().time
            || caller.timer_driver().is_none()
        {
            return Err(McpError::invalid_request(
                "interactive input requires caller I/O and time authority and its timer driver",
            ));
        }
        if caller
            .budget()
            .deadline
            .is_some_and(|deadline| caller.now() >= deadline)
        {
            return Err(McpError::internal_error(
                "interactive input reached the original caller deadline; no further continuation was submitted",
            ));
        }
        Ok(caller)
    })
}

fn terminal_remaining(cx: &Cx, budget: OperationBudget) -> McpResult<Duration> {
    let remaining = budget.remaining(cx)?;
    Ok(cx
        .budget()
        .remaining_time(cx.now())
        .map_or(remaining, |caller| caller.min(remaining)))
}

fn require_editable_terminal(terminal: &File) -> McpResult<()> {
    require_foreground_terminal(terminal)?;
    let settings = rustix::termios::tcgetattr(terminal).map_err(|_| terminal_unavailable())?;
    if !settings
        .local_modes
        .contains(rustix::termios::LocalModes::ICANON | rustix::termios::LocalModes::ECHO)
    {
        return Err(McpError::invalid_params(
            "interactive input requires a terminal with canonical line editing and visible echo enabled",
        ));
    }
    Ok(())
}

fn require_foreground_terminal(terminal: &File) -> McpResult<()> {
    if rustix::termios::tcgetpgrp(terminal).ok() != Some(rustix::process::getpgrp()) {
        return Err(McpError::invalid_params(
            "interactive input requires ownership of the foreground terminal process group",
        ));
    }
    Ok(())
}

fn review_too_large() -> McpError {
    McpError::invalid_params(
        "interactive input exceeds the complete 64 KiB review limit; nothing was truncated or submitted",
    )
}

/// Lossless JSON escapes make terminal controls, bidi text, and apparent
/// hyperlinks inert. A complete response remains editable using JSON syntax.
fn review_json(value: &Value) -> McpResult<String> {
    let json = serde_json::to_string_pretty(value).map_err(|_| review_too_large())?;
    let mut output = String::new();
    for character in json.chars() {
        if character == '/' {
            output.push_str("\\/");
        } else if character == '\u{7f}' {
            output.push_str("\\u007f");
        } else if character.is_ascii() {
            output.push(character);
        } else {
            use std::fmt::Write as _;
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(&mut output, "\\u{unit:04x}").map_err(|_| review_too_large())?;
            }
        }
        if output.len() > MAX_REVIEW_BYTES {
            return Err(review_too_large());
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(requests: Value) -> InputRequiredResult {
        let fastmcp_protocol::ExactJsonValue::Object(requests) =
            fastmcp_protocol::parse_exact_json(&requests.to_string()).unwrap()
        else {
            panic!("object")
        };
        InputRequiredResult::new(
            Some(requests),
            Some("opaque-state-canary".into()),
            fastmcp_protocol::ResultMeta::empty(),
        )
        .unwrap()
    }

    fn form() -> Value {
        json!({"review": {"method": "elicitation/create", "params": {
            "message": "Choose a label", "requestedSchema": {
                "type": "object", "properties": {"label": {"type": "string", "minLength": 2}}, "required": ["label"]
            }
        }}})
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn task_sampling_review_uses_the_embedded_shape_and_preserves_requested_values() {
        let embedded = json!({
            "messages": [{"role": "user", "content": {"type": "text", "text": "Review this reply"}}],
            "maxTokens": 16,
            "systemPrompt": "Keep the reviewed response brief",
            "temperature": 0.25,
            "stopSequences": ["END"],
            "metadata": {"purpose": "review"}
        });
        let mut callback = embedded.clone();
        callback["_meta"] = json!({});
        let parameters =
            task_sampling_parameters(serde_json::from_value(callback).unwrap()).unwrap();
        assert_eq!(parameters, embedded);
        let requests = json!({"input": {"method": "sampling/createMessage", "params": parameters}});
        assert!(admit_requests(&requests).is_ok());
        let input = input(requests.clone());
        let typed = admit_requests(&requests).unwrap();
        assert!(admit_responses(
            &input,
            &typed,
            br#"{"input":{"role":"assistant","model":"operator-supplied","content":{"type":"text","text":"reviewed"}}}"#,
        )
        .is_ok());
    }

    #[test]
    fn interactive_answers_require_complete_duplicate_free_correctly_typed_maps() {
        let values = json!({"first": {"method": "roots/list"}, "second": {"method": "roots/list"}});
        let input = input(values.clone());
        let requests = admit_requests(&values).unwrap();
        for bytes in [
            br#"{"first":{"roots":[]}}"#.as_slice(),
            br#"{"first":{"roots":[]},"first":{"roots":[]},"second":{"roots":[]}}"#,
            br#"{"first":{"action":"decline"},"second":{"roots":[]}}"#,
            br#"{"first":{"roots":[]},"second":{"roots":[]},"extra":{"roots":[]}}"#,
            br#"{"first":{"roots":[{"uri":"https://example.test/"}]},"second":{"roots":[]}}"#,
        ] {
            assert!(admit_responses(&input, &requests, bytes).is_err());
        }
        assert_eq!(
            admit_responses(
                &input,
                &requests,
                br#"{"first":{"roots":[]},"second":{"roots":[]}}"#
            )
            .unwrap()
            .len(),
            2
        );
    }

    #[test]
    fn interactive_form_answers_apply_schema_and_never_transmit_unrequested_fields() {
        let values = form();
        let input = input(values.clone());
        let requests = admit_requests(&values).unwrap();
        for bytes in [
            br#"{"review":{"action":"accept","content":{"label":"x"}}}"#.as_slice(),
            br#"{"review":{"action":"accept","content":{"label":"ok","extra":"private"}}}"#,
            br#"{"review":{"action":"accept","content":{}}}"#,
            br#"{"review":{"action":"decline","content":{"label":"private"}}}"#,
        ] {
            assert!(admit_responses(&input, &requests, bytes).is_err());
        }
        for bytes in [
            br#"{"review":{"action":"accept","content":{"label":"ok"}}}"#.as_slice(),
            br#"{"review":{"action":"decline"}}"#,
            br#"{"review":{"action":"cancel"}}"#,
        ] {
            assert!(admit_responses(&input, &requests, bytes).is_ok());
        }
    }

    #[test]
    fn interactive_review_refuses_secret_forms_and_unsafe_urls_without_effects() {
        let mut secret = form();
        secret["review"]["params"]["message"] = json!("Enter your password");
        assert!(admit_requests(&secret).is_err());
        for (target, annotation, value) in [
            ("schema", "description", json!("Enter your private key")),
            ("schema", "title", json!("Account password")),
            ("schema", "writeOnly", json!(true)),
            ("field", "format", json!("password")),
        ] {
            let mut annotated = form();
            let schema = &mut annotated["review"]["params"]["requestedSchema"];
            if target == "schema" {
                schema[annotation] = value;
            } else {
                schema["properties"]["label"][annotation] = value;
            }
            assert!(admit_requests(&annotated).is_err());
        }
        for url in [
            "https://example.test/flow",
            "http://example.test/flow",
            "https://user@example.test/flow",
            "https://example.test/flow?grant=secret",
            "https://example.test/flow#grant",
            "file:///private",
            "javascript:alert(1)",
        ] {
            assert!(admit_requests(&json!({"review": {"method": "elicitation/create", "params": {"mode": "url", "message": "External approval", "url": url}}})).is_err());
        }
    }

    #[test]
    fn interactive_review_is_complete_lossless_inert_json() {
        let value = json!({"id\u{1b}": "https://example.test/\u{202e}🦀\n\u{7}\u{7f}"});
        let rendered = review_json(&value).unwrap();
        assert!(rendered.is_ascii());
        assert!(!rendered.contains("https://"));
        assert!(!rendered.contains('\u{1b}'));
        assert!(!rendered.contains('\u{7f}'));
        assert_eq!(serde_json::from_str::<Value>(&rendered).unwrap(), value);
        assert!(review_json(&json!({"schema": "x".repeat(MAX_REVIEW_BYTES)})).is_err());
    }

    #[test]
    fn interactive_terminal_authority_refuses_restricted_callers_before_any_descriptor_effect() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};
        let runtime = super::super::build_cli_runtime().unwrap();
        let caller = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let budget = OperationBudget::new(30).unwrap();
        assert!(admit_terminal_effects(&caller, budget).is_ok());
        for restriction in [
            CapSet::<true, true, true, false, true>::MASK,
            CapSet::<true, false, true, true, true>::MASK,
        ] {
            with_caller_context(&caller, || {
                let _restriction = Cx::push_restriction(restriction);
                let error = admit_terminal_effects(&caller, budget).unwrap_err();
                assert!(error.message.contains("I/O and time authority"));
            });
        }
        let detached = Cx::for_request();
        assert!(detached.timer_driver().is_none());
        let detached_error = admit_terminal_effects(&detached, budget).unwrap_err();
        assert!(detached_error.message.contains("timer driver"));
        drop(caller);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}
