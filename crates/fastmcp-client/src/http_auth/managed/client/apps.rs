//! Bounded Apps Hosts whose entire lifetime stays inside a managed OAuth grant.
//!
//! Authenticated discovery, Host effects, MRTR and opted-in Tasks retain the
//! original credential lifetime. No raw client, bridge or stream escapes.

use super::callbacks::CallbackBoundary;
use super::{ManagedHttpClient, ManagedHttpClientError};
use crate::http_auth::managed::{OAuthSessionError, deadline_after};
use crate::mcp_apps::{
    McpAppsCatalogBinding, McpAppsHostError, McpAppsViewTool, McpAppsWireBridgeTransport,
    McpAppsWireHostConfiguration, McpAppsWireHostEffects,
};
use asupersync::Cx;
use fastmcp_core::McpRequestCancellation;
use fastmcp_protocol::{
    McpAppsBridgeLifecycle, McpAppsCancelledControlParams, McpAppsDisplayMode,
    McpAppsDisplayModeParams, McpAppsJsonRpcRequestId, McpAppsProgressControlParams,
    McpAppsRoutedMethod, McpAppsSamplingParams, McpAppsSamplingResult, McpAppsSandboxPolicy,
    McpAppsUpdateModelContextParams,
};
use serde_json::Value;
use std::fmt;
use std::future::{Future, poll_fn};
use std::task::Poll;

/// Work limit for one credential-bound View.
///
/// The managed client's operation timeout independently bounds the entire
/// session. A bridge turn may receive matching cancellation while waiting for
/// a result, or expire an outstanding request; this is not an exact frame count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedMcpAppsLimits {
    maximum_turns: usize,
}

impl ManagedMcpAppsLimits {
    /// Allows between one and 4,096 bridge turns.
    pub fn new(maximum_turns: usize) -> Result<Self, ManagedMcpAppsError> {
        if !(1..=4_096).contains(&maximum_turns) {
            return Err(ManagedMcpAppsError::InvalidPolicy);
        }
        Ok(Self { maximum_turns })
    }
}

impl Default for ManagedMcpAppsLimits {
    fn default() -> Self {
        Self { maximum_turns: 256 }
    }
}

/// Immutable policies consumed by one credential-bound Apps View.
///
/// Defaults preserve the ordinary managed Host: no compiled sandbox policy
/// and no same-server catalog authorization. Neither a binding nor any cursor
/// is stored on the managed client or inherited by a later View.
#[derive(Clone, Debug, Default)]
pub struct ManagedMcpAppsOptions {
    limits: ManagedMcpAppsLimits,
    sandbox_policy: Option<McpAppsSandboxPolicy>,
    server_catalogs: Option<(McpAppsCatalogBinding, bool)>,
}

impl ManagedMcpAppsOptions {
    /// Starts with an explicit work bound and no catalog authorization.
    #[must_use]
    pub fn new(limits: ManagedMcpAppsLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Binds the View's advertised grants to this compiled renderer policy.
    ///
    /// The embedder must install the same policy in its renderer, as described
    /// by [`ManagedHttpClient::serve_mcp_apps_wire_host_with_sandbox_policy`].
    #[must_use]
    pub fn with_sandbox_policy(mut self, policy: McpAppsSandboxPolicy) -> Self {
        self.sandbox_policy = Some(policy);
        self
    }

    /// Authorizes this View's same-server resource and resource-template lists,
    /// and optionally its prompt list, with private Host-owned continuations.
    ///
    /// The six binding values are trusted embedder labels describing an
    /// already admitted View, resource, origin, principal, server and catalog
    /// revision. They neither authenticate browser messages nor establish an
    /// OAuth identity. The carrier must enforce the bound resource/origin;
    /// never copy these labels from a View request. All labels must be nonempty
    /// and bounded, and the resource must be an absolute URI. Invalid bindings
    /// fail here, before credential acquisition or discovery.
    ///
    /// `allow_prompts` is explicit local prompt-list authorization. The runner
    /// also requires the authenticated server discovery to advertise prompts;
    /// no invented Apps `serverPrompts` capability is emitted. Resource lists
    /// still require the Host's ordinary `serverResources` capability.
    ///
    /// Cancel this session before changing its origin, principal, server,
    /// authorization or catalog revision. The runner exposes no live rebinding
    /// surface. A subsequent invocation creates a fresh Host and rejects every
    /// old cursor, even when all binding labels are identical. These labels are
    /// retained privately and are redacted by `Debug`.
    pub fn with_server_catalogs(
        mut self,
        binding: McpAppsCatalogBinding,
        allow_prompts: bool,
    ) -> Result<Self, ManagedMcpAppsError> {
        binding
            .validate()
            .map_err(|_| ManagedMcpAppsError::InvalidPolicy)?;
        self.server_catalogs = Some((binding, allow_prompts));
        Ok(self)
    }
}

/// Why a session finished. Neither outcome retains a live View.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedMcpAppsOutcome {
    /// The ordinary graceful teardown exchange completed.
    ViewClosed { processed_turns: usize },
    /// Local work policy ended the session without claiming peer teardown.
    TurnLimit { processed_turns: usize },
}

/// Sanitized failures; peer data, credentials and callback messages are omitted.
#[derive(Debug)]
pub enum ManagedMcpAppsError {
    InvalidPolicy,
    Managed(ManagedHttpClientError),
    NotNegotiated,
    Bridge,
}

impl fmt::Display for ManagedMcpAppsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPolicy => "invalid managed Apps session policy",
            Self::Managed(_) => "managed Apps authorization or transport failed",
            Self::NotNegotiated => "authenticated peer did not activate MCP Apps",
            Self::Bridge => "managed Apps bridge failed",
        })
    }
}
impl std::error::Error for ManagedMcpAppsError {}
impl From<OAuthSessionError> for ManagedMcpAppsError {
    fn from(error: OAuthSessionError) -> Self {
        Self::Managed(ManagedHttpClientError::Session(error))
    }
}

impl ManagedHttpClient {
    /// Serves one View after authenticated Apps discovery under this login.
    ///
    /// Select Apps on the supplied ClientBuilder before constructing this
    /// client. The embedder supplies its isolated carrier and explicit Host
    /// effects/consent policy. No renderer, browser authentication, credentials
    /// or catalog authorization is fabricated. Admitted tool calls and resource
    /// reads are forwarded. Same-server catalog listing requires the explicit
    /// per-View binding accepted by [`Self::serve_mcp_apps_wire_host_configured`].
    ///
    /// The original operation timeout covers acquisition, discovery, View
    /// input, callbacks and continuations. Credential expiry, revocation,
    /// login closure or cancellation drops the whole bridge. A View never
    /// refreshes or silently rebinds to a different credential. A later
    /// explicit session must negotiate and initialize its own View again.
    ///
    /// Tasks additionally require this client's explicit with_tasks selection
    /// and per-call Host consent. Local cancellation stops observation; it does
    /// not implicitly issue durable remote tasks/cancel.
    ///
    /// Every started session retires this client's connection and catalog
    /// cursors on return, failure or abandonment. Sibling clients sharing the
    /// login remain usable. No raw client, bridge or stream is returned.
    pub async fn serve_mcp_apps_wire_host<T, E>(
        &mut self,
        cx: &Cx,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        effects: E,
        limits: ManagedMcpAppsLimits,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        self.serve_mcp_apps_wire_host_configured(
            cx,
            transport,
            configuration,
            effects,
            ManagedMcpAppsOptions::new(limits),
        )
        .await
    }

    /// Explicit-cancellation counterpart of Self::serve_mcp_apps_wire_host.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_mcp_apps_wire_host_with_cancellation<T, E>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        effects: E,
        limits: ManagedMcpAppsLimits,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        self.serve_mcp_apps_wire_host_configured_with_cancellation(
            cx,
            cancellation,
            transport,
            configuration,
            effects,
            ManagedMcpAppsOptions::new(limits),
        )
        .await
    }

    /// Serves one credential-bound View with an exact compiled sandbox policy.
    ///
    /// Compile the selected document's policy against the embedder's Host
    /// ceiling and install that same policy in its renderer. This runner binds
    /// the advertised sandbox grants to the supplied policy before the View
    /// can initialize, replacing any raw sandbox claim in `configuration`.
    /// The policy is immutable for this View and remains inside the original
    /// credential lifetime, including during callbacks and continuations.
    ///
    /// This method does not install browser CSP, validate HTML conformance, or
    /// satisfy the embedder's external-domain warning and consent duties.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_mcp_apps_wire_host_with_sandbox_policy<T, E>(
        &mut self,
        cx: &Cx,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        sandbox_policy: McpAppsSandboxPolicy,
        effects: E,
        limits: ManagedMcpAppsLimits,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        self.serve_mcp_apps_wire_host_configured(
            cx,
            transport,
            configuration,
            effects,
            ManagedMcpAppsOptions::new(limits).with_sandbox_policy(sandbox_policy),
        )
        .await
    }

    /// Cancellation-aware counterpart of
    /// [`Self::serve_mcp_apps_wire_host_with_sandbox_policy`].
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_mcp_apps_wire_host_with_sandbox_policy_and_cancellation<T, E>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        sandbox_policy: McpAppsSandboxPolicy,
        effects: E,
        limits: ManagedMcpAppsLimits,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        self.serve_mcp_apps_wire_host_configured_with_cancellation(
            cx,
            cancellation,
            transport,
            configuration,
            effects,
            ManagedMcpAppsOptions::new(limits).with_sandbox_policy(sandbox_policy),
        )
        .await
    }

    /// Serves one View with composable sandbox and same-server catalog policies.
    ///
    /// Catalog bindings, opaque continuations, compiled sandbox grants and Host
    /// effects all live inside the same original OAuth credential and operation
    /// deadline. A later token refresh or View never inherits this authority.
    /// Supported View-to-server catalogs are `resources/list`,
    /// `resources/templates/list` and explicitly authorized `prompts/list`.
    /// This does not add a browser renderer or new Apps method descriptors.
    ///
    /// The embedder must cancel the session if a bound identity, origin,
    /// authorization or catalog revision changes; see
    /// [`ManagedMcpAppsOptions::with_server_catalogs`]. All lifecycle and
    /// connection-retirement guarantees of [`Self::serve_mcp_apps_wire_host`]
    /// apply to this entrypoint.
    pub async fn serve_mcp_apps_wire_host_configured<T, E>(
        &mut self,
        cx: &Cx,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        effects: E,
        options: ManagedMcpAppsOptions,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        self.serve_mcp_apps_wire_host_configured_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            transport,
            configuration,
            effects,
            options,
        )
        .await
    }

    /// Explicit-cancellation counterpart of
    /// [`Self::serve_mcp_apps_wire_host_configured`].
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_mcp_apps_wire_host_configured_with_cancellation<T, E>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        effects: E,
        options: ManagedMcpAppsOptions,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        self.serve_mcp_apps_wire_host_inner(
            cx,
            cancellation,
            transport,
            configuration,
            effects,
            options,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_mcp_apps_wire_host_inner<T, E>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        effects: E,
        options: ManagedMcpAppsOptions,
    ) -> Result<ManagedMcpAppsOutcome, ManagedMcpAppsError>
    where
        T: McpAppsWireBridgeTransport,
        E: McpAppsWireHostEffects,
    {
        let ManagedMcpAppsOptions {
            limits,
            sandbox_policy,
            server_catalogs,
        } = options;
        if self.closed {
            return Err(ManagedMcpAppsError::Managed(ManagedHttpClientError::Closed));
        }
        // Take custody before any await. Abandonment cannot restore consumed
        // response state or previously issued catalog cursors.
        let previous = self.connection.take();
        self.session.check(cx, cancellation)?;
        let deadline = deadline_after(cx, self.operation_timeout)?;
        let session = self.session.clone();
        let builder = self.builder.clone();
        let log_level = self.log_level;
        #[cfg(feature = "tasks")]
        let tasks_enabled = self.tasks_enabled;
        let guarded = session.await_active(
            cx,
            cancellation,
            deadline,
            None,
            Box::pin(async {
                let snapshot = session
                    .credential_with_cancellation(cx, cancellation)
                    .await?;
                let reusable = previous.filter(|old| old.generation == snapshot.generation());
                session
                    .await_credential(
                        cx,
                        cancellation,
                        deadline,
                        snapshot.expires_at(),
                        &snapshot.credential.revoked,
                        Box::pin(async {
                            let mut client = match reusable {
                                Some(connection) => connection.client,
                                None => match builder
                                    .http_bearer_credential(snapshot.credential().clone())
                                    .connect_http_client_with_cx(cx)
                                    .await
                                {
                                    Ok(client) => client,
                                    Err(_) => {
                                        return Ok(Err(ManagedMcpAppsError::Managed(
                                            ManagedHttpClientError::Connection,
                                        )));
                                    }
                                },
                            };
                            if let Some(level) = log_level
                                && client.set_log_level_typed(level).is_err()
                            {
                                return Ok(Err(ManagedMcpAppsError::Managed(
                                    ManagedHttpClientError::InvalidPolicy,
                                )));
                            }
                            if !client.mcp_apps_active() {
                                return Ok(Err(ManagedMcpAppsError::NotNegotiated));
                            }
                            // Prompt authorization is an intersection: Apps has
                            // no serverPrompts marker to substitute for actual
                            // authenticated discovery of the originating server.
                            let server_catalogs =
                                server_catalogs.map(|(binding, allow_prompts)| {
                                    let discovered =
                                        client.server_discovery().is_some_and(|discovery| {
                                            discovery
                                                .capabilities()
                                                .entries()
                                                .contains_key("prompts")
                                        });
                                    (binding, allow_prompts && discovered)
                                });
                            let boundary =
                                CallbackBoundary::new(&session, cancellation, deadline, &snapshot);
                            if boundary.install(cx, &mut client).is_err() {
                                return Ok(Err(ManagedMcpAppsError::Bridge));
                            }
                            let transport = GuardedTransport {
                                inner: transport,
                                boundary: boundary.clone(),
                            };
                            let effects = GuardedEffects {
                                inner: effects,
                                cx,
                                boundary: boundary.clone(),
                                #[cfg(feature = "tasks")]
                                tasks_enabled,
                            };
                            let host = match client.mcp_apps_wire_host(transport, configuration) {
                                Ok(host) => host,
                                Err(_) => return Ok(Err(ManagedMcpAppsError::Bridge)),
                            };
                            let host = match sandbox_policy {
                                Some(policy) => match host.with_sandbox_policy(policy) {
                                    Ok(host) => host,
                                    Err(_) => return Ok(Err(ManagedMcpAppsError::Bridge)),
                                },
                                None => host,
                            };
                            let mut host = host.with_effects(effects);
                            if let Some((binding, allow_prompts)) = server_catalogs
                                && host.bind_server_catalogs(binding, allow_prompts).is_err()
                            {
                                return Ok(Err(ManagedMcpAppsError::InvalidPolicy));
                            }
                            for processed_turns in 1..=limits.maximum_turns {
                                // Includes deferred frames that do not revisit the
                                // carrier. Boxing avoids retaining the large Host
                                // processing future inline in the managed runner.
                                if guarded_call(&boundary, cx, || Box::pin(host.process_next(cx)))
                                    .await
                                    .and_then(std::convert::identity)
                                    .is_err()
                                {
                                    return Ok(Err(ManagedMcpAppsError::Bridge));
                                }
                                if host.lifecycle() == McpAppsBridgeLifecycle::Closed {
                                    return Ok(Ok(ManagedMcpAppsOutcome::ViewClosed {
                                        processed_turns,
                                    }));
                                }
                            }
                            Ok(Ok(ManagedMcpAppsOutcome::TurnLimit {
                                processed_turns: limits.maximum_turns,
                            }))
                        }),
                    )
                    .await
            }),
        );
        // Both guards recheck authority before publishing any completed value.
        // Their precise cancellation/expiry reason wins over a bridge refusal.
        Box::pin(guarded).await?
    }
}

// Check callback construction, each poll and destruction of a ready future.
// A future's constructor, poll or Drop may revoke the login in the same poll;
// no returned answer may then authorize a continuation or View disclosure.
async fn guarded_call<T, F>(
    boundary: &CallbackBoundary,
    cx: &Cx,
    construct: impl FnOnce() -> F,
) -> Result<T, McpAppsHostError>
where
    F: Future<Output = T>,
{
    boundary.check(cx).map_err(McpAppsHostError::Core)?;
    let mut future = Some(Box::pin(construct()));
    boundary.check(cx).map_err(McpAppsHostError::Core)?;
    poll_fn(|task| {
        boundary.check(cx).map_err(McpAppsHostError::Core)?;
        let result = future
            .as_mut()
            .expect("guard is polled only until completion")
            .as_mut()
            .poll(task);
        if result.is_ready() {
            drop(future.take());
        }
        boundary.check(cx).map_err(McpAppsHostError::Core)?;
        match result {
            Poll::Ready(value) => Poll::Ready(Ok(value)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

struct GuardedTransport<T> {
    inner: T,
    boundary: CallbackBoundary,
}
impl<T: McpAppsWireBridgeTransport> McpAppsWireBridgeTransport for GuardedTransport<T> {
    async fn send_to_view(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
        guarded_call(&self.boundary, cx, || self.inner.send_to_view(cx, frame)).await?
    }
    async fn receive_from_view(&mut self, cx: &Cx) -> Result<String, McpAppsHostError> {
        guarded_call(&self.boundary, cx, || self.inner.receive_from_view(cx)).await?
    }
}

struct GuardedEffects<'a, E> {
    inner: E,
    cx: &'a Cx,
    boundary: CallbackBoundary,
    #[cfg(feature = "tasks")]
    tasks_enabled: bool,
}
impl<E: McpAppsWireHostEffects> McpAppsWireHostEffects for GuardedEffects<'_, E> {
    async fn operation(
        &mut self,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
    ) -> Result<Value, McpAppsHostError> {
        guarded_call(&self.boundary, self.cx, || {
            self.inner.operation(method, params)
        })
        .await?
    }
    async fn approve_view_tool_call(
        &mut self,
        cx: &Cx,
        tool: &McpAppsViewTool,
        params: &fastmcp_protocol::McpAppsToolCallParams,
    ) -> Result<(), McpAppsHostError> {
        guarded_call(&self.boundary, cx, || {
            self.inner.approve_view_tool_call(cx, tool, params)
        })
        .await?
    }
    async fn sampling_create_message(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: &McpAppsSamplingParams,
    ) -> Result<McpAppsSamplingResult, McpAppsHostError> {
        guarded_call(&self.boundary, cx, || {
            self.inner.sampling_create_message(cx, cancellation, params)
        })
        .await?
    }
    async fn resolve_server_input(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: &Value,
        input_required: &fastmcp_protocol::InputRequiredResult,
    ) -> Result<fastmcp_protocol::FinalInputResponses, McpAppsHostError> {
        guarded_call(&self.boundary, cx, || {
            self.inner
                .resolve_server_input(cx, cancellation, method, params, input_required)
        })
        .await?
    }
    #[cfg(feature = "tasks")]
    async fn server_task_policy(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: &Value,
    ) -> Result<Option<crate::mcp_apps::McpAppsServerTaskPolicy>, McpAppsHostError> {
        self.boundary.check(cx).map_err(McpAppsHostError::Core)?;
        if !self.tasks_enabled {
            return Ok(None);
        }
        guarded_call(&self.boundary, cx, || {
            self.inner.server_task_policy(cx, cancellation, params)
        })
        .await?
    }
    #[cfg(feature = "tasks")]
    async fn approve_server_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: &Value,
        task: &crate::FinalTask,
    ) -> Result<(), McpAppsHostError> {
        self.boundary.check(cx).map_err(McpAppsHostError::Core)?;
        if !self.tasks_enabled {
            return Err(McpAppsHostError::Core(
                fastmcp_core::McpError::invalid_request(
                    "Managed Apps Tasks require explicit local selection",
                ),
            ));
        }
        guarded_call(&self.boundary, cx, || {
            self.inner
                .approve_server_task(cx, cancellation, params, task)
        })
        .await?
    }
    #[cfg(feature = "tasks")]
    fn approve_server_task_cancellation(
        &mut self,
        cx: &Cx,
        params: &Value,
        task: &crate::FinalTask,
    ) -> Result<bool, McpAppsHostError> {
        self.boundary.check(cx).map_err(McpAppsHostError::Core)?;
        if !self.tasks_enabled {
            return Ok(false);
        }
        let approved = self
            .inner
            .approve_server_task_cancellation(cx, params, task);
        // A Host callback may revoke its own login. Such a grant must never
        // survive into the retained remote cancellation operation.
        self.boundary.check(cx).map_err(McpAppsHostError::Core)?;
        approved
    }
    async fn update_model_context(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: &McpAppsUpdateModelContextParams,
    ) -> Result<(), McpAppsHostError> {
        guarded_call(&self.boundary, cx, || {
            self.inner.update_model_context(cx, cancellation, params)
        })
        .await?
    }
    async fn request_display_mode(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: McpAppsDisplayModeParams,
        current: Option<McpAppsDisplayMode>,
    ) -> Result<McpAppsDisplayModeParams, McpAppsHostError> {
        guarded_call(&self.boundary, cx, || {
            self.inner
                .request_display_mode(cx, cancellation, params, current)
        })
        .await?
    }
    async fn notification(
        &mut self,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
    ) -> Result<(), McpAppsHostError> {
        guarded_call(&self.boundary, self.cx, || {
            self.inner.notification(method, params)
        })
        .await?
    }
    async fn progress(
        &mut self,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsProgressControlParams,
    ) -> Result<(), McpAppsHostError> {
        guarded_call(&self.boundary, self.cx, || {
            self.inner.progress(request_id, params)
        })
        .await?
    }
    fn cancelled(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        self.boundary.check(cx).map_err(McpAppsHostError::Core)?;
        let result = self.inner.cancelled(cx, request_id, params);
        self.boundary.check(cx).map_err(McpAppsHostError::Core)?;
        result
    }
    async fn approve_view_teardown(&mut self) -> bool {
        guarded_call(&self.boundary, self.cx, || {
            self.inner.approve_view_teardown()
        })
        .await
        .unwrap_or(false)
    }
}
