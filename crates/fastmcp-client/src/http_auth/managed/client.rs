//! High-level MCP calls under a shared, rotating OAuth grant.
//!
//! Each logical operation obtains a current managed credential before using the
//! ordinary `HttpClient`. A new credential generation creates a new discovery
//! connection and cache; old catalog entries cannot survive a scope change.
//! Renewal happens before the operation, never in response to an HTTP error.
//!
//! Discovery, schema repair, reverse handlers, and the completed response all
//! share the operation's deadline and the original token's lifetime. There is
//! deliberately no accessor for the raw client or an escaping response stream.
//! Dropping a polled operation drops its connection rather than returning
//! possibly half-consumed state to the next operation.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use asupersync::Cx;
use fastmcp_core::{CanonicalHttpUrl, McpErrorCode, McpRequestCancellation};
use fastmcp_protocol::CoreResult;
use fastmcp_protocol::extensions::NegotiatedExtension;
use fastmcp_protocol::http_headers::ParameterHeaderBinding;
use serde_json::Value;

use super::{ManagedOAuthSession, OAuthSessionError, deadline_after};
use crate::http_executor::parameter_headers::ReviewedToolHeaders;
use crate::{ClientBuilder, HttpClient, HttpClientError, LoggingLevel, ProtocolPolicy};

/// Apps Hosts whose complete lifetime stays inside a managed OAuth grant.
#[cfg(feature = "apps")]
pub mod apps;
#[cfg(feature = "apps")]
pub use apps::ManagedMcpAppsOptions;
pub(crate) mod callbacks;
mod catalog;
mod core_listen;
mod cursors;
mod extensions;
mod mrtr;
pub(crate) use catalog::CatalogCollector;
pub use catalog::{CatalogError, CatalogLimits, Collected as CatalogCollection, ManagedCatalog};
use cursors::{CatalogKind, CursorLedger};
pub use extensions::{ManagedExtensionLimits, ManagedExtensionResult};
#[cfg(feature = "tasks")]
mod tasks;
#[cfg(feature = "tasks")]
pub(crate) use tasks::{
    HttpTaskInputTransport, TaskInputTransport, resolve_snapshot_with_transport,
};
#[cfg(feature = "tasks")]
pub use tasks::{ManagedFinalTaskDriver, ManagedTaskWatchEvent, ManagedTaskWatchOutcome};

/// Sanitized high-level failures. The original session error remains available
/// for typed handling, but formatting never includes transport or peer data.
pub enum ManagedHttpClientError {
    InvalidPolicy,
    Closed,
    Session(OAuthSessionError),
    Connection,
    Request {
        code: Option<McpErrorCode>,
    },
    /// A complete catalog exceeded its bounds or failed continuation admission.
    Catalog(CatalogError),
    /// A cursor cannot cross a reconnect or a credential-generation change.
    CatalogGenerationChanged,
    /// The cursor was not issued by this client's current catalog traversal.
    InvalidCatalogCursor,
    /// A peer cursor exceeded the local retention bound or fresh custody failed.
    CatalogCursorUnavailable,
    /// An automatic Task owner cannot move between managed client instances.
    #[cfg(feature = "tasks")]
    TaskDriverOwnerMismatch,
}

impl fmt::Debug for ManagedHttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => f.write_str("ManagedHttpClientError::InvalidPolicy"),
            Self::Closed => f.write_str("ManagedHttpClientError::Closed"),
            Self::Session(_) => f.write_str("ManagedHttpClientError::Session(..)"),
            Self::Connection => f.write_str("ManagedHttpClientError::Connection"),
            Self::Request { code } => f
                .debug_struct("ManagedHttpClientError::Request")
                .field("code", code)
                .finish(),
            Self::Catalog(error) => f
                .debug_tuple("ManagedHttpClientError::Catalog")
                .field(error)
                .finish(),
            Self::CatalogGenerationChanged => {
                f.write_str("ManagedHttpClientError::CatalogGenerationChanged")
            }
            Self::InvalidCatalogCursor => {
                f.write_str("ManagedHttpClientError::InvalidCatalogCursor")
            }
            Self::CatalogCursorUnavailable => {
                f.write_str("ManagedHttpClientError::CatalogCursorUnavailable")
            }
            #[cfg(feature = "tasks")]
            Self::TaskDriverOwnerMismatch => {
                f.write_str("ManagedHttpClientError::TaskDriverOwnerMismatch")
            }
        }
    }
}

impl fmt::Display for ManagedHttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPolicy => "invalid managed HTTP client policy",
            Self::Closed => "managed HTTP client is closed",
            Self::Session(_) => "managed OAuth operation failed",
            Self::Connection => "authenticated MCP discovery failed",
            Self::Request { .. } => "authenticated MCP request failed; not replayed",
            Self::Catalog(error) => return fmt::Display::fmt(error, f),
            Self::CatalogGenerationChanged => {
                "catalog credential generation changed; restart listing without a cursor"
            }
            Self::InvalidCatalogCursor => {
                "catalog cursor is stale, unissued, or belongs to another catalog"
            }
            Self::CatalogCursorUnavailable => {
                "catalog continuation could not be retained within local bounds"
            }
            #[cfg(feature = "tasks")]
            Self::TaskDriverOwnerMismatch => "Task driver belongs to a different managed client",
        })
    }
}

impl std::error::Error for ManagedHttpClientError {}

impl From<OAuthSessionError> for ManagedHttpClientError {
    fn from(error: OAuthSessionError) -> Self {
        Self::Session(error)
    }
}

impl From<CatalogError> for ManagedHttpClientError {
    fn from(error: CatalogError) -> Self {
        Self::Catalog(error)
    }
}

fn request_error(error: HttpClientError) -> ManagedHttpClientError {
    let code = match error {
        HttpClientError::CoreResult(error) => Some(error.code),
        _ => None,
    };
    // Messages/data can reflect tokens, resource names, or private inputs.
    // Keep only the typed protocol error code, not the original diagnostics.
    ManagedHttpClientError::Request { code }
}

struct Connection {
    client: HttpClient,
    generation: u64,
    cursors: CursorLedger,
}

// Only completed values cross the managed guard. This private sum is not an
// escape hatch for raw clients, callbacks or credential-bearing stream owners.
enum CallResult {
    Core(Box<CoreResult>),
    Catalog(Result<catalog::Collected, ManagedHttpClientError>),
    CoreListen(core_listen::ListenResult),
    Extension(Box<ManagedExtensionResult>),
    ExtensionAdmission(Box<NegotiatedExtension>),
    ExtensionNotification,
    #[cfg(feature = "tasks")]
    Task(Box<tasks::TaskResult>),
}

impl CallResult {
    // Other completed operations cannot be returned by a single-core-call API.
    fn into_core(self) -> Result<CoreResult, ManagedHttpClientError> {
        match self {
            Self::Core(value) => Ok(*value),
            Self::Catalog(_)
            | Self::CoreListen(_)
            | Self::Extension(_)
            | Self::ExtensionAdmission(_)
            | Self::ExtensionNotification => Err(ManagedHttpClientError::InvalidPolicy),
            #[cfg(feature = "tasks")]
            Self::Task(_) => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }

    fn publish_catalog(
        &mut self,
        cursors: &mut CursorLedger,
        kind: CatalogKind,
    ) -> Result<(), ManagedHttpClientError> {
        match self {
            Self::Core(value) => cursors.publish(kind, value),
            Self::Catalog(Ok(_)) => {
                // A completed traversal has no caller-visible continuation.
                cursors.take(kind, None)?;
                Ok(())
            }
            Self::Catalog(Err(_))
            | Self::CoreListen(_)
            | Self::Extension(_)
            | Self::ExtensionAdmission(_)
            | Self::ExtensionNotification => Err(ManagedHttpClientError::InvalidPolicy),
            #[cfg(feature = "tasks")]
            Self::Task(_) => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }
}

/// A reusable high-level HTTP client whose authentication is caller-owned.
///
/// `new` performs no I/O. The first operation performs authenticated discovery.
/// Further operations reuse its connection only while the credential generation
/// is unchanged. Acquisition uses the session's existing bounded single-flight
/// renewal, so independent clients sharing that session share one refresh.
///
/// Resource TLS trust belongs to the supplied `ClientBuilder`; configure
/// `http_resource_root_certificate` there for private-resource deployments.
/// Token-issuer roots do not grant resource trust. The builder's bearer, if any,
/// is replaced by this explicitly selected session before every connection.
/// `Auto` and legacy plans are rejected before acquiring a grant.
///
/// The wrapper accepts completed core calls and, with the `tasks` feature and
/// explicit `with_tasks` selection, completed official Tasks operations. Task
/// snapshots are data, not authorization or live response owners. Core event
/// observers run inside a bounded managed listen; subscription streams and
/// arbitrary callbacks into a raw `HttpClient` remain unexposed, because those
/// could escape the credential lifetime guard.
/// Registered third-party extension calls and proof-bearing notifications use
/// that same guard. Extension event observers receive bounded live progress and
/// notifications; only a completed, admitted result can leave the operation.
///
/// Returned catalog cursors are opaque, single-use LOCAL handles, not the
/// upstream cursor bytes. Pass them back only to the same client's same list
/// method. One pending continuation is retained per catalog kind; starting or
/// advancing that list supersedes its previous handle. Renewal, disconnection,
/// and failed or abandoned operations retire all handles. An unrelated call
/// cannot make an old cursor valid again, even if a peer reuses its cursor text.
/// Every started core event listen also retires all handles and cached state
/// on return, since a listen gap cannot establish that a catalog is current.
pub struct ManagedHttpClient {
    session: ManagedOAuthSession,
    builder: ClientBuilder,
    operation_timeout: Duration,
    log_level: Option<LoggingLevel>,
    connection: Option<Connection>,
    closed: bool,
    #[cfg(feature = "tasks")]
    tasks_enabled: bool,
    // Unlike a cached native connection, this custody survives credential
    // renewal. It never transfers to another client, even one sharing a login.
    #[cfg(feature = "tasks")]
    task_owner: std::sync::Arc<()>,
}

impl fmt::Debug for ManagedHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedHttpClient")
            .field("closed", &self.closed)
            .field("cached_generation", &self.cached_credential_generation())
            .field("operation_timeout", &self.operation_timeout)
            .finish_non_exhaustive()
    }
}

fn admit_builder(
    builder: &ClientBuilder,
    resource: &CanonicalHttpUrl,
    timeout: Duration,
) -> Result<(), ManagedHttpClientError> {
    let plan = builder.selected_protocol_plan();
    if timeout.is_zero()
        || timeout > Duration::from_mins(15)
        || resource.scheme() != "https"
        || plan.policy() != ProtocolPolicy::ModernOnly
        || plan.modern_post_target() != Some(resource.as_str())
    {
        return Err(ManagedHttpClientError::InvalidPolicy);
    }
    // The public side-effect-free admission path also checks the compiled
    // protocol feature surface. No discovery, refresh, or callback runs here.
    builder
        .http_negotiation()
        .map_err(|_| ManagedHttpClientError::InvalidPolicy)?;
    Ok(())
}

impl ManagedHttpClient {
    /// Selects one managed login and exact ModernOnly resource before any I/O.
    /// The finite timeout covers acquisition, discovery, and the whole logical
    /// operation, including MRTR and reviewed parameter-header repair.
    pub fn new(
        session: ManagedOAuthSession,
        builder: ClientBuilder,
        operation_timeout: Duration,
    ) -> Result<Self, ManagedHttpClientError> {
        admit_builder(&builder, session.resource(), operation_timeout)?;
        Ok(Self {
            session,
            builder,
            operation_timeout,
            log_level: None,
            connection: None,
            closed: false,
            #[cfg(feature = "tasks")]
            tasks_enabled: false,
            #[cfg(feature = "tasks")]
            task_owner: std::sync::Arc::new(()),
        })
    }

    /// Selects the RFC 5424 severity floor stamped as
    /// `io.modelcontextprotocol/logLevel` on post-discovery requests.
    ///
    /// Without an explicit log level, MCP 2026-07-28 HTTP response streams
    /// refuse `notifications/message` records fail-closed. The selected floor
    /// survives connection retirement and OAuth credential renewal.
    #[must_use]
    pub fn with_log_level(mut self, level: LoggingLevel) -> Self {
        self.set_log_level(level);
        self
    }

    /// Updates the RFC 5424 severity floor stamped on subsequent modern HTTP
    /// requests, including across connection retirement and OAuth renewal.
    pub fn set_log_level(&mut self, level: LoggingLevel) {
        self.log_level = Some(level);
        if let Some(connection) = &mut self.connection {
            let _ = connection.client.set_log_level_typed(level);
        }
    }

    /// Returns the modern request `logLevel` floor configured on this client.
    #[must_use]
    pub const fn log_level(&self) -> Option<LoggingLevel> {
        self.log_level
    }

    pub fn resource(&self) -> &CanonicalHttpUrl {
        self.session.resource()
    }

    /// Introspection only: generation is local to the selected OAuth session.
    pub fn cached_credential_generation(&self) -> Option<u64> {
        self.connection
            .as_ref()
            .map(|connection| connection.generation)
    }

    /// Permanently closes this client, not sibling clients sharing its login.
    /// To revoke the shared login as well, close its `ManagedOAuthSession`.
    pub fn close(&mut self) {
        self.closed = true;
        self.connection = None;
    }

    /// Returns the admitted discovery snapshot for the current managed grant.
    ///
    /// The first call performs authenticated discovery. Reuse still acquires
    /// and checks the current credential: renewal discards the old connection
    /// and discovers again, while expiry, cancellation or closure cannot expose
    /// a snapshot from a retired grant. This returns completed metadata only,
    /// never a raw client or a promise that cached capabilities remain current.
    pub async fn server_discovery(
        &mut self,
        cx: &Cx,
    ) -> Result<fastmcp_protocol::ServerDiscoverResult, ManagedHttpClientError> {
        self.server_discovery_with_cancellation(cx, &McpRequestCancellation::new())
            .await
    }

    /// Observes discovery with operation-local cancellation and the same
    /// credential, runtime and deadline guards as every managed MCP call.
    pub async fn server_discovery_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> Result<fastmcp_protocol::ServerDiscoverResult, ManagedHttpClientError> {
        match self.perform(cx, cancellation, Call::Discovery).await? {
            CoreResult::Final(fastmcp_protocol::FinalCoreResult::Discover(discovery)) => {
                Ok(discovery)
            }
            _ => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }

    pub async fn list_tools(
        &mut self,
        cx: &Cx,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.list_tools_with_cancellation(cx, &McpRequestCancellation::new(), cursor)
            .await
    }

    pub async fn list_tools_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Tools(cursor)).await
    }

    pub async fn list_resources(
        &mut self,
        cx: &Cx,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.list_resources_with_cancellation(cx, &McpRequestCancellation::new(), cursor)
            .await
    }

    pub async fn list_resources_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Resources(cursor))
            .await
    }

    pub async fn list_resource_templates(
        &mut self,
        cx: &Cx,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.list_resource_templates_with_cancellation(cx, &McpRequestCancellation::new(), cursor)
            .await
    }

    pub async fn list_resource_templates_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Templates(cursor))
            .await
    }

    pub async fn list_prompts(
        &mut self,
        cx: &Cx,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.list_prompts_with_cancellation(cx, &McpRequestCancellation::new(), cursor)
            .await
    }

    pub async fn list_prompts_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        cursor: Option<&str>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Prompts(cursor)).await
    }

    pub async fn call_tool(
        &mut self,
        cx: &Cx,
        name: &str,
        arguments: Value,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.call_tool_with_cancellation(cx, &McpRequestCancellation::new(), name, arguments)
            .await
    }

    pub async fn call_tool_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        name: &str,
        arguments: Value,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Tool { name, arguments })
            .await
    }

    pub async fn call_tool_with_reviewed_headers(
        &mut self,
        cx: &Cx,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &(dyn Fn(&ParameterHeaderBinding) -> bool + Send + Sync),
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.call_tool_with_reviewed_headers_and_cancellation(
            cx,
            &McpRequestCancellation::new(),
            arguments,
            reviewed,
            review,
        )
        .await
    }

    pub async fn call_tool_with_reviewed_headers_and_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        arguments: Value,
        reviewed: &ReviewedToolHeaders,
        review: &(dyn Fn(&ParameterHeaderBinding) -> bool + Send + Sync),
    ) -> Result<CoreResult, ManagedHttpClientError> {
        // A mismatching disclosure plan is not a reason to spend a refresh
        // token or open a connection before the ordinary client rejects it.
        if reviewed.resource() != self.session.resource() {
            return Err(ManagedHttpClientError::InvalidPolicy);
        }
        self.perform(
            cx,
            cancellation,
            Call::Reviewed {
                arguments,
                reviewed,
                review,
            },
        )
        .await
    }

    pub async fn read_resource(
        &mut self,
        cx: &Cx,
        uri: &str,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.read_resource_with_cancellation(cx, &McpRequestCancellation::new(), uri)
            .await
    }

    pub async fn read_resource_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        uri: &str,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Read(uri)).await
    }

    pub async fn get_prompt(
        &mut self,
        cx: &Cx,
        name: &str,
        arguments: HashMap<String, String>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.get_prompt_with_cancellation(cx, &McpRequestCancellation::new(), name, arguments)
            .await
    }

    pub async fn get_prompt_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        name: &str,
        arguments: HashMap<String, String>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Prompt { name, arguments })
            .await
    }

    /// Completes one prompt or resource-template argument under this login.
    ///
    /// Acquisition, discovery and completion share the managed operation's
    /// deadline and credential lifetime. This returns only a completed result;
    /// no raw client or response stream can outlive the selected credential.
    pub async fn complete(
        &mut self,
        cx: &Cx,
        params: crate::CompletionParams,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.complete_with_cancellation(cx, &McpRequestCancellation::new(), params)
            .await
    }

    /// Completes an argument with caller-owned, operation-local cancellation.
    /// Cancelling or abandoning completion does not close the shared login.
    pub async fn complete_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: crate::CompletionParams,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform(cx, cancellation, Call::Complete(params)).await
    }

    async fn perform(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        call: Call<'_>,
    ) -> Result<CoreResult, ManagedHttpClientError> {
        self.perform_any(cx, cancellation, call).await?.into_core()
    }

    async fn perform_any(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        call: Call<'_>,
    ) -> Result<CallResult, ManagedHttpClientError> {
        if self.closed {
            return Err(ManagedHttpClientError::Closed);
        }
        // A refusal before acquisition is still terminal for retained state.
        // In particular, a pre-cancelled call or a closed shared login must
        // not leave its discovery, catalog cache or cursor custody reusable.
        // Invalid cursor preflight below remains non-consuming for an active
        // owner; lifecycle refusal must be handled before that distinction.
        let deadline = match self
            .session
            .check(cx, cancellation)
            .and_then(|()| {
                let timeout = match &call {
                    Call::Mrtr(request) => request.remaining_timeout(self.operation_timeout)?,
                    Call::CoreListenRecovery(request) => request
                        .deadline()
                        .checked_duration_since(std::time::Instant::now())
                        .filter(|remaining| !remaining.is_zero())
                        .map(|remaining| remaining.min(self.operation_timeout))
                        .ok_or(OAuthSessionError::TimedOut)?,
                    _ => self.operation_timeout,
                };
                deadline_after(cx, timeout)
            })
        {
            Ok(deadline) => deadline,
            Err(error) => {
                self.connection = None;
                return Err(error.into());
            }
        };
        let catalog = call.catalog();
        let continuation = catalog.is_some_and(|(_, cursor)| cursor.is_some());
        if let Some((kind, Some(cursor))) = catalog {
            let previous = self
                .connection
                .as_ref()
                .ok_or(ManagedHttpClientError::CatalogGenerationChanged)?;
            // Refuse unknown/cross-catalog handles before acquiring a token.
            // A newer connection alone cannot establish a cursor's provenance.
            if !previous.cursors.admits(kind, cursor) {
                return Err(ManagedHttpClientError::InvalidCatalogCursor);
            }
        }

        // Taking custody before the first await makes abandonment terminal for
        // this connection. A subsequent explicit operation must discover anew.
        let previous = self.connection.take();
        let session = self.session.clone();
        let builder = self.builder.clone();
        let log_level = self.log_level;
        fn require_send<F: std::future::Future + Send>(f: F) -> F {
            f
        }
        let guarded = session.await_active(
            cx,
            cancellation,
            deadline,
            None,
            Box::pin(require_send(async {
                let snapshot = require_send(
                    session.credential_with_cancellation(cx, cancellation),
                )
                .await?;
                let generation = snapshot.generation();
                if continuation
                    && previous
                        .as_ref()
                        .is_none_or(|old| old.generation != generation)
                {
                    return Ok(Err(ManagedHttpClientError::CatalogGenerationChanged));
                }
                // Scope/credential changes invalidate the entire ordinary client,
                // including its discovery capabilities and response/catalog caches.
                let reusable = previous.filter(|old| old.generation == generation);
                require_send(session.await_credential(
                    cx,
                    cancellation,
                    deadline,
                    snapshot.expires_at(),
                    &snapshot.credential.revoked,
                    Box::pin(require_send(async {
                        let (mut client, mut cursors) = match reusable {
                            Some(connection) => (connection.client, connection.cursors),
                            None => match builder
                                .http_bearer_credential(snapshot.credential().clone())
                                .connect_http_client_with_cx(cx)
                                .await
                            {
                                Ok(client) => (client, CursorLedger::default()),
                                Err(_) => return Ok(Err(ManagedHttpClientError::Connection)),
                            },
                        };
                        if let Some(level) = log_level
                            && client.set_log_level_typed(level).is_err()
                        {
                            return Ok(Err(ManagedHttpClientError::InvalidPolicy));
                        }
                        let wire_cursor = match catalog {
                            Some((kind, cursor)) => match cursors.take(kind, cursor) {
                                Ok(cursor) => cursor,
                                Err(error) => return Ok(Err(error)),
                            },
                            None => None,
                        };
                        let callbacks = callbacks::CallbackBoundary::new(
                            &session,
                            cancellation,
                            deadline,
                            &snapshot,
                        );
                        let result = callbacks
                            .dispatch(cx, call, &mut client, wire_cursor.as_deref())
                            .await;
                        let mut value = match result {
                            // A failed traversal never restores its connection
                            // or releases a successful partial catalog.
                            Ok(CallResult::Catalog(Err(error))) => return Ok(Err(error)),
                            Ok(value) => value,
                            Err(error) => return Ok(Err(request_error(error))),
                        };
                        if let Some((kind, _)) = catalog {
                            if let Err(error) = value.publish_catalog(&mut cursors, kind) {
                                return Ok(Err(error));
                            }
                        }
                        Ok(Ok((
                            value,
                            Connection {
                                client,
                                generation,
                                cursors,
                            },
                        )))
                    })),
                ))
                .await
            })),
        );
        // Heap the outer guard rather than awaiting it inline. `await_active`
        // wraps the whole two-layer credential guard, and `perform` holds its
        // frame inline -- which every one of the fourteen public verbs then
        // paid at its own `.await` (bd-y2xoc). Boxing here keeps both this fn
        // and those verbs private/unchanged in signature.
        //
        // Note for anyone tempted to box `Call::dispatch` instead: that was
        // measured and is a NO-OP, because dispatch already runs inside the
        // `Box::pin(async { .. })` closures above, so boxing it just nests one
        // allocation inside another. Every future size came back byte-identical.
        let guarded = require_send(Box::pin(guarded)).await?;
        let (value, connection) = guarded?;
        // Both managed guards have made their final cancellation/expiry checks.
        // Failed or abandoned requests never restore their connection or cache.
        // A core listen also retires successful state: its terminal or local
        // stop begins an observation gap, not proof that old caches are current.
        if !matches!(&value, CallResult::CoreListen(_)) {
            self.connection = Some(connection);
        }
        Ok(value)
    }
}

enum Call<'a> {
    Discovery,
    Tools(Option<&'a str>),
    Resources(Option<&'a str>),
    Templates(Option<&'a str>),
    Prompts(Option<&'a str>),
    Catalog(CatalogKind, CatalogLimits),
    CoreListen(core_listen::ListenRequest<'a>),
    CoreListenRecovery(core_listen::RecoveryRequest<'a>),
    Extension(extensions::ExtensionRequest<'a>),
    ExtensionAdmission(&'a fastmcp_protocol::ExtensionId),
    ExtensionNotification(extensions::ExtensionNotification<'a>),
    Tool {
        name: &'a str,
        arguments: Value,
    },
    Mrtr(mrtr::Request<'a>),
    Reviewed {
        arguments: Value,
        reviewed: &'a ReviewedToolHeaders,
        review: &'a (dyn Fn(&ParameterHeaderBinding) -> bool + Send + Sync),
    },
    Read(&'a str),
    Complete(crate::CompletionParams),
    Prompt {
        name: &'a str,
        arguments: HashMap<String, String>,
    },
    #[cfg(feature = "tasks")]
    Task(tasks::TaskCall<'a>),
}

impl<'a> Call<'a> {
    fn catalog(&self) -> Option<(CatalogKind, Option<&'a str>)> {
        match self {
            Self::Tools(cursor) => Some((CatalogKind::Tools, *cursor)),
            Self::Resources(cursor) => Some((CatalogKind::Resources, *cursor)),
            Self::Templates(cursor) => Some((CatalogKind::Templates, *cursor)),
            Self::Prompts(cursor) => Some((CatalogKind::Prompts, *cursor)),
            Self::Catalog(kind, _) => Some((*kind, None)),
            _ => None,
        }
    }

    async fn dispatch(
        self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        client: &mut HttpClient,
        wire_cursor: Option<&str>,
        boundary: &callbacks::CallbackBoundary,
    ) -> Result<CallResult, HttpClientError> {
        let result = match self {
            Self::Discovery => {
                boundary.check(cx).map_err(HttpClientError::CoreResult)?;
                client
                    .server_discovery()
                    .map(|discovery| {
                        CoreResult::Final(fastmcp_protocol::FinalCoreResult::Discover(discovery))
                    })
                    .ok_or_else(|| {
                        HttpClientError::CoreResult(fastmcp_core::McpError::invalid_request(
                            "Managed HTTP connection has no modern discovery result",
                        ))
                    })
            }
            Self::Tools(_) => client.list_tools(cx, wire_cursor).await,
            Self::Resources(_) => client.list_resources(cx, wire_cursor).await,
            Self::Templates(_) => client.list_resource_templates(cx, wire_cursor).await,
            Self::Prompts(_) => client.list_prompts(cx, wire_cursor).await,
            Self::Catalog(kind, limits) => {
                return Ok(CallResult::Catalog(
                    Box::pin(catalog::collect(cx, boundary, client, kind, limits)).await,
                ));
            }
            Self::CoreListen(request) => {
                return Box::pin(request.dispatch(cx, client, boundary))
                    .await
                    .map(CallResult::CoreListen);
            }
            Self::CoreListenRecovery(request) => {
                return Box::pin(request.dispatch(cx, client, boundary))
                    .await
                    .map(CallResult::CoreListen);
            }
            Self::Extension(request) => {
                return Box::pin(request.dispatch(cx, client, boundary))
                    .await
                    .map(|result| CallResult::Extension(Box::new(result)));
            }
            Self::ExtensionAdmission(extension_id) => {
                boundary.check(cx).map_err(HttpClientError::CoreResult)?;
                let admitted = client
                    .negotiated_extensions()
                    .and_then(|extensions| extensions.active(extension_id).cloned())
                    .ok_or_else(|| {
                        HttpClientError::CoreResult(fastmcp_core::McpError::invalid_request(
                            "Managed discovery did not activate the requested extension",
                        ))
                    })?;
                return Ok(CallResult::ExtensionAdmission(Box::new(admitted)));
            }
            Self::ExtensionNotification(notification) => {
                notification.dispatch(cx, client, boundary).await?;
                return Ok(CallResult::ExtensionNotification);
            }
            Self::Tool { name, arguments } => {
                client
                    .call_tool_with_cancellation(cx, cancellation, name, arguments)
                    .await
            }
            Self::Mrtr(request) => {
                return request.dispatch(cx, cancellation, client, boundary).await;
            }
            Self::Reviewed {
                arguments,
                reviewed,
                review,
            } => {
                client
                    .call_tool_with_reviewed_headers_and_cancellation_sync(
                        cx,
                        cancellation,
                        arguments,
                        reviewed,
                        review,
                    )
                    .await
            }
            Self::Read(uri) => client.read_resource(cx, uri).await,
            Self::Complete(params) => client.complete(cx, params).await,
            Self::Prompt { name, arguments } => client.get_prompt(cx, name, arguments).await,
            #[cfg(feature = "tasks")]
            Self::Task(call) => {
                return call
                    .dispatch(cx, cancellation, client, boundary)
                    .await
                    .map(|result| CallResult::Task(Box::new(result)));
            }
        };
        result.map(|value| CallResult::Core(Box::new(value)))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod completion_api_tests {
    use super::*;
    use std::future::Future;

    fn completed_result(_: impl Future<Output = Result<CoreResult, ManagedHttpClientError>>) {}

    // Compile the public call shapes without acquiring a grant or constructing
    // an unguarded/raw client. No concrete parameter layout is duplicated here.
    // Both of these are compile-only shape tests, as the comment above says:
    // the closure is never invoked, and its whole job is to prove the public
    // call typechecks and yields the declared future. `completed_result` is
    // the type assertion. `clippy::no_effect_underscore_binding` is therefore
    // literally right -- the binding has no runtime effect -- and the effect
    // being absent is the design. Allowed rather than restructured: turning
    // each into a `const _: fn(..)` item would silence the lint but drop two
    // rows from the crate's test inventory, which reads as deleting tests.
    #[test]
    #[allow(clippy::no_effect_underscore_binding)]
    fn completion_returns_a_typed_managed_result() {
        let _check = |client: &mut ManagedHttpClient, cx: &Cx, params: crate::CompletionParams| {
            completed_result(client.complete(cx, params));
        };
    }

    #[test]
    #[allow(clippy::no_effect_underscore_binding)]
    fn completion_accepts_caller_owned_cancellation() {
        let _check = |client: &mut ManagedHttpClient,
                      cx: &Cx,
                      cancellation: &McpRequestCancellation,
                      params: crate::CompletionParams| {
            completed_result(client.complete_with_cancellation(cx, cancellation, params));
        };
    }
}
