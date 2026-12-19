//! Modern, caller-driven request execution over owned memory or native stdio.
//!
//! Endpoints are supplied by the application. The client owns no runtime,
//! reader thread, background pump or network connector. Callers may start several
//! executions, then drive any handle; the one reader routes other owners'
//! responses and progress without consuming their results.
//! High-level catalog and resource reads reuse complete results under peer
//! freshness hints, bounded connection-local storage and admitted invalidation.
//! Owned execution handles and raw requests always retain direct wire behavior.

use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, poll_fn};
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite};
use fastmcp_core::{McpError, McpErrorCode, McpRequestCancellation, McpResult};
use fastmcp_protocol::extensions::{
    ClientExtensionDiscovery, ExtensionDescriptorRegistry, ExtensionSettingsCompatibilityResolver,
};
use fastmcp_protocol::protocol_policy::{MODERN_PROTOCOL_VERSION, ProtocolEra};
use fastmcp_protocol::{
    ClientCapabilities, ClientInfo, CoreRequest, CoreResult, ExtensionId, FinalCoreResult,
    FinalRequestMeta, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, RequestId,
    ServerCapabilities, ServerDiscoverResult,
};
use fastmcp_transport::memory::MemoryTransport;
use fastmcp_transport::{ReceivedTransportFrame, Transport, TransportError};
use serde_json::Value;

use crate::cache::{FinalCachePageLookup, final_cache_hints};
use crate::execution::{
    CancellationRequested, ExternalExecutionPolicy, FinalCacheTtlDiagnostic, RequestExecution,
    RequestExecutor, decode_core_result_with_cache_ttl_from_source,
};
use crate::session::{ClientExtensionResultAdmission, ClientExtensionRuntime, ClientSession};
use crate::{
    CachePartitionKey, FinalCacheKey, FinalCacheMiss, FinalCachePageState, FinalCachePolicy,
    FinalCacheStats, RequestTimeoutPolicy, ReverseRequestHandlers, transport_error_to_mcp,
};

#[cfg(feature = "apps")]
mod apps;
mod catalog;
mod interaction;
mod io;
mod subscriptions;

use io::{ClientReceiver, ClientSendPermit, ClientSender};

#[cfg(feature = "apps")]
pub use apps::McpAppsMemoryClientWirePolicy;
pub use subscriptions::{MemorySubscriptionEvent, MemorySubscriptionExecution};

/// Caller-owned asynchronous NDJSON client, without process spawning.
///
/// Configure it with [`AsyncStdioClient::builder`] and connect using
/// [`AsyncStdioClientBuilder::connect_stdio_io`]. The same modern dispatcher
/// backs memory and native I/O, so typed core results, independent executions,
/// catalog caches, subscriptions, MRTR, and enabled Tasks share their existing
/// admission and resource bounds. The supplied handles must implement genuine
/// nonblocking `asupersync` I/O. No runtime, worker, or reader task is created.
///
/// The transport retains incomplete incoming frames across dropped receive
/// futures. Dropping a send before its first accepted byte preserves siblings;
/// abandoning a partial frame closes the connection and releases all owners.
/// Response clocks start only after the complete outgoing frame is flushed.
/// Ready reads and short writes can span several executor turns without a
/// timer. Waiting on a stalled peer requires the caller's timer driver.
pub type AsyncStdioClient = MemoryClient;
/// Configuration shared by native stdio and bounded memory clients.
pub type AsyncStdioClientBuilder = MemoryClientBuilder;
/// An independently owned native stdio core execution.
pub type AsyncStdioRequestExecution = MemoryRequestExecution;
/// A native stdio request's admitted notification or typed result.
pub type AsyncStdioRequestEvent = MemoryRequestEvent;
/// An independently owned native stdio extension execution.
pub type AsyncStdioExtensionExecution = MemoryExtensionExecution;
/// A native stdio extension's admitted notification or exact result.
pub type AsyncStdioExtensionEvent = MemoryExtensionEvent;
/// An independently owned native stdio subscription.
pub type AsyncStdioSubscriptionExecution = MemorySubscriptionExecution;
/// An acknowledged native stdio subscription event or terminal result.
pub type AsyncStdioSubscriptionEvent = MemorySubscriptionEvent;

#[cfg(feature = "tasks")]
mod tasks;
#[cfg(feature = "tasks")]
pub use tasks::{
    FinalTaskSubmission, FinalTaskSubmissionError, FinalTaskSubmissionEvent,
    FinalTaskSubmissionState,
};

const CHECKPOINT_INTERVAL: Duration = Duration::from_millis(20);
const SEND_ADMISSION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DIAGNOSTICS: usize = 1_024;
const MAX_CACHE_INGRESS_FRAMES: usize = 64;
// This exclusion also applies when the typed Tasks implementation is absent.
const TASKS_EXTENSION_NAME: &str = "io.modelcontextprotocol/tasks";

/// An immediately ready transport need never suspend on its own. Yield
/// before starting more work so the previous turn's result, error or
/// publication is visible without another poll.
#[derive(Default)]
struct DriveBatch {
    turns: usize,
    yields: Arc<AtomicU64>,
}

impl DriveBatch {
    const LIMIT: usize = 64;

    fn wait(&self) -> crate::OperationWait {
        crate::OperationWait::MemoryDriver(Arc::clone(&self.yields))
    }

    fn is_full(&self) -> bool {
        self.turns >= Self::LIMIT
    }

    async fn yield_now(&mut self) {
        self.turns = 0;
        // The counter is observed only around synchronous polls. It
        // carries no data between threads and never controls admission.
        self.yields.fetch_add(1, Ordering::Relaxed);
        asupersync::runtime::yield_now().await;
    }

    async fn before_turn(&mut self) {
        if self.is_full() {
            self.yield_now().await;
        }
        self.turns += 1;
    }

    /// A blocked flush can accumulate many notifications before the first
    /// wait. After either a yield or a callback, restart the owner checks.
    /// Never hold a queue lock across user code or dequeue before a yield.
    async fn observe_one(
        &mut self,
        execution: &mut RequestExecution<ExternalMemoryTransport>,
        method: Option<&str>,
        observer: impl FnOnce(JsonRpcRequest) -> McpResult<()>,
    ) -> McpResult<bool> {
        if self.is_full() {
            if !execution.has_observed_notification(method) {
                return Ok(false);
            }
            self.yield_now().await;
        } else {
            let Some(notification) = execution.pop_observed_notification(method) else {
                return Ok(false);
            };
            self.turns += 1;
            observer(notification)?;
        }
        Ok(true)
    }
}

/// The executor owns correlation, never the memory channel's actual I/O.
#[derive(Debug)]
struct ExternalMemoryTransport;

impl Transport for ExternalMemoryTransport {
    fn send(&mut self, _: &Cx, _: &JsonRpcMessage) -> Result<(), TransportError> {
        Err(TransportError::Io(std::io::Error::other(
            "memory executor writes require an owned channel permit",
        )))
    }

    fn recv(&mut self, _: &Cx) -> Result<JsonRpcMessage, TransportError> {
        Err(TransportError::Io(std::io::Error::other(
            "memory executor ingress belongs to its asynchronous driver",
        )))
    }

    fn close(&mut self, _: &Cx) -> Result<(), TransportError> {
        Ok(())
    }
}

type MemoryExecutor = RequestExecutor<ExternalMemoryTransport>;

/// The submission outlives its send future. A reply can arrive after the
/// native delimiter is written but before the writer finishes flushing.
#[derive(Default)]
struct SubmissionAttempt {
    publication: io::PublicationObservation,
    execution: Option<MemoryRequestExecution>,
}

// A proxy reuses one upstream across downstream callers. Its writer must
// service readable input before letting a new caller own notifications.
// Only a tracked Task submission needs evidence of the first accepted byte.
#[derive(Clone, Copy)]
enum Submission<T> {
    Direct,
    Proxy,
    Tracked(T),
}

/// One independently owned ordinary modern request on a [`MemoryClient`].
///
/// Dropping an unfinished handle elects local cancellation immediately. Its
/// bounded cancellation control is committed on the next client drive before
/// new application work; Drop itself never waits for capacity. The exact late
/// response remains owned by a tombstone and cannot complete a sibling.
pub struct MemoryRequestExecution {
    owner: Arc<()>,
    inner: RequestExecution<ExternalMemoryTransport>,
    request: CoreRequest,
    allow_tasks: bool,
    received_at: Option<Instant>,
    finished: bool,
}

impl std::fmt::Debug for MemoryRequestExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryRequestExecution")
            .field("request_id", self.request_id())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl MemoryRequestExecution {
    /// The exact monotonically allocated ID actually published to the peer.
    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        self.inner.request_id()
    }

    fn has_final_response(&self) -> bool {
        self.inner.terminal_reason() == Some(crate::ExecutionTerminalReason::FinalResponse)
    }
}

/// A request-owned notification or the one typed final outcome.
#[derive(Debug)]
pub enum MemoryRequestEvent {
    /// Valid progress carrying this exact execution's advertised token.
    Notification(JsonRpcRequest),
    /// The method-specific final result, including any input-required branch
    /// and admitted open result members. No continuation is retried implicitly.
    Result(Box<CoreResult>),
}

/// One admitted extension request on a [`MemoryClient`].
///
/// The handle retains the exact extension owner and result authority installed
/// before publication. Dropping an unfinished handle cancels only that request;
/// its deferred control follows the same bounded path as ordinary core work.
pub struct MemoryExtensionExecution {
    owner: Arc<()>,
    inner: RequestExecution<ExternalMemoryTransport>,
    raw_result_source: Option<String>,
    finished: bool,
}

impl std::fmt::Debug for MemoryExtensionExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryExtensionExecution")
            .field("request_id", self.request_id())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl MemoryExtensionExecution {
    /// The exact ID actually published to the peer.
    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        self.inner.request_id()
    }

    /// The exact admitted result JSON after its successful result event.
    ///
    /// This source preserves number spellings and member order independently
    /// of the parsed result value. Errors and unfinished executions have none.
    #[must_use]
    pub fn raw_result_source(&self) -> Option<&str> {
        self.raw_result_source.as_deref()
    }
}

/// A request-owned progress notification or one admitted extension result.
#[derive(Debug)]
pub enum MemoryExtensionEvent {
    /// Progress carrying this execution's exact advertised token.
    Notification(JsonRpcRequest),
    /// A result admitted by the immutable extension authority for this request.
    Result(Value),
}

/// Configures one modern client for an already owned bounded memory endpoint.
///
/// The builder freezes extension descriptors and local settings before any
/// discovery request is published. Connection setup uses only the supplied
/// runtime context and consumes no background worker or independent runtime.
pub struct MemoryClientBuilder {
    client_info: ClientInfo,
    capabilities: ClientCapabilities,
    extension_runtime: Option<Arc<ClientExtensionRuntime>>,
    timeout_policy: RequestTimeoutPolicy,
    reverse_request_handlers: ReverseRequestHandlers,
    #[cfg(feature = "apps")]
    mcp_apps_settings: Option<crate::McpAppsClientSettings>,
    #[cfg(feature = "tasks")]
    tasks_enabled: bool,
}

impl std::fmt::Debug for MemoryClientBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryClientBuilder")
            .field("client_info", &self.client_info)
            .field("timeout_policy", &self.timeout_policy)
            .field(
                "has_modern_handlers",
                &self.reverse_request_handlers.has_modern_handlers(),
            )
            .finish_non_exhaustive()
    }
}

impl MemoryClientBuilder {
    /// Uses the supplied identity and default capabilities and response bounds.
    #[must_use]
    pub fn new(client_info: ClientInfo) -> Self {
        Self {
            client_info,
            capabilities: ClientCapabilities::default(),
            extension_runtime: None,
            timeout_policy: RequestTimeoutPolicy::default(),
            reverse_request_handlers: ReverseRequestHandlers::new(),
            #[cfg(feature = "apps")]
            mcp_apps_settings: None,
            #[cfg(feature = "tasks")]
            tasks_enabled: false,
        }
    }

    /// Sets ordinary client capabilities.
    ///
    /// Nonempty extension settings must exactly match the settings installed
    /// by [`Self::extension_registry`]; raw capability advertisements never
    /// grant extension execution authority. The official Tasks advertisement
    /// requires the separately selected Tasks builder policy.
    #[must_use]
    pub fn capabilities(mut self, capabilities: ClientCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Sets finite idle and absolute response bounds, including discovery.
    pub fn timeout_policy(mut self, policy: RequestTimeoutPolicy) -> McpResult<Self> {
        RequestTimeoutPolicy::new(policy.idle_timeout(), policy.absolute_timeout())?;
        self.timeout_policy = policy;
        Ok(self)
    }

    /// Installs one frozen registry and its locally configured extension settings.
    ///
    /// Every local settings owner must have a descriptor. The factory must
    /// produce an independent compatibility resolver for each negotiation;
    /// notification activation also obtains fresh current-message authority.
    /// Only methods admitted by the peer's successful discovery are executable.
    pub fn extension_registry<F, R>(
        mut self,
        descriptors: ExtensionDescriptorRegistry,
        client_discovery: ClientExtensionDiscovery,
        resolver_factory: F,
    ) -> McpResult<Self>
    where
        F: Fn() -> R + Send + Sync + 'static,
        R: ExtensionSettingsCompatibilityResolver + Send + 'static,
    {
        if self.extension_runtime.is_some() {
            return Err(McpError::invalid_params(
                "Memory client extension registry is already configured",
            ));
        }
        self.extension_runtime = Some(Arc::new(ClientExtensionRuntime::new(
            descriptors,
            client_discovery,
            resolver_factory,
        )?));
        Ok(self)
    }

    /// Connects to an exact modern peer over the supplied endpoint.
    pub async fn connect(self, cx: &Cx, transport: MemoryTransport) -> McpResult<MemoryClient> {
        self.connect_with_cancellation(cx, &McpRequestCancellation::new(), transport)
            .await
    }

    /// Connects with explicit cancellation; failed discovery releases both halves.
    pub async fn connect_with_cancellation(
        self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: MemoryTransport,
    ) -> McpResult<MemoryClient> {
        MemoryClient::connect_configured(cx, cancellation, transport, self).await
    }

    /// Connects an exact modern peer over caller-owned asynchronous byte I/O.
    ///
    /// The reader and writer can be native pipes, socket halves, or other
    /// nonblocking `asupersync` adapters. They become the client's sole owned
    /// endpoint; no process is spawned and no runtime is selected implicitly.
    /// Discovery failure drops both handles. Enabled extensions, MRTR handlers,
    /// subscriptions and Tasks use the same policies configured on this builder.
    pub async fn connect_stdio_io<R, W>(
        self,
        cx: &Cx,
        reader: R,
        writer: W,
    ) -> McpResult<AsyncStdioClient>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        self.connect_stdio_io_with_cancellation(cx, &McpRequestCancellation::new(), reader, writer)
            .await
    }

    /// Connects native byte I/O with explicit discovery cancellation.
    pub async fn connect_stdio_io_with_cancellation<R, W>(
        self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        reader: R,
        writer: W,
    ) -> McpResult<AsyncStdioClient>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (receiver, sender) = io::stdio_halves(reader, writer);
        MemoryClient::connect_halves(cx, cancellation, receiver, sender, self).await
    }
}

/// A modern-only asynchronous client for an existing bounded memory endpoint.
///
/// Ordinary core methods share the same typed protocol admission and request
/// executor as other clients. Configured extensions use their own admitted
/// execution and notification APIs. Independently owned subscriptions share
/// the same reader and executor, with bounded per-listener event queues.
/// Client metadata is frozen at connect and stamped on every request.
///
/// A caller timer driver is required when an operation must wait: response
/// deadlines and the 30-second send-admission bound remain observable even if
/// the peer is silent. There is no blocking-pool or reactor requirement.
/// The driver yields between batches of ready frames and buffered events so
/// sibling tasks on the caller's runtime can run and request cancellation.
///
/// A terminal connection failure releases both endpoints by the end of the
/// client turn. If a detached handle triggers failure, the next admission
/// releases them. The peer can still drain previously committed requests.
///
/// [`fastmcp_core::OperatorSnapshot::capture`] observes the live executor's
/// admission state without sending, receiving, or servicing queued controls.
/// A closed client continues to report its terminal executor state.
pub struct MemoryClient {
    receiver: ClientReceiver,
    sender: ClientSender,
    // A ready response can immediately lead to another wait or a control
    // write. Keep one budget across those transitions and across owners.
    drive_batch: DriveBatch,
    executor: MemoryExecutor,
    pub(super) owner: Arc<()>,
    session: ClientSession,
    next_id: i64,
    timeout_policy: RequestTimeoutPolicy,
    log_level: Option<crate::LoggingLevel>,
    reverse_request_handlers: ReverseRequestHandlers,
    subscriptions: subscriptions::MemorySubscriptionRegistry,
    cache_diagnostics: VecDeque<FinalCacheTtlDiagnostic>,
    #[cfg(feature = "tasks")]
    tasks: Option<tasks::MemoryTaskRuntime>,
    closed: bool,
}

/// A single turn borrowing the real endpoints. The executor owns outcomes,
/// but cannot release the client's I/O when it fails the connection.
struct ClientIo<'a> {
    sender: &'a mut ClientSender,
    receiver: &'a mut ClientReceiver,
    drive_batch: &'a mut DriveBatch,
    executor: &'a MemoryExecutor,
    subscriptions: &'a mut subscriptions::MemorySubscriptionRegistry,
    cx: &'a Cx,
}

impl Drop for ClientIo<'_> {
    fn drop(&mut self) {
        // Write guards unwind first. A terminal turn can leave a peer
        // waiting on either channel even when there are no listeners.
        if self.executor.terminal_error().is_some() {
            release_failed_connection(self.sender, self.receiver, self.subscriptions);
        }
    }
}

fn release_failed_connection(
    sender: &mut ClientSender,
    receiver: &mut ClientReceiver,
    subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
) {
    // A caller can keep the failed client to drain elected results. Retire
    // cached payloads and fence outstanding fills once, even when disabled.
    if !matches!(receiver, ClientReceiver::Closed) {
        subscriptions.final_result_cache.clear();
    }
    subscriptions.discard_failed_events();
    sender.release_after_failure(receiver);
}

impl std::fmt::Debug for MemoryClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryClient")
            .field("next_id", &self.next_id)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl fastmcp_core::OperatorSnapshotSource<fastmcp_core::OperatorExecutorCapacity> for MemoryClient {
    fn operator_snapshot(
        &self,
    ) -> Result<fastmcp_core::OperatorExecutorSnapshot, fastmcp_core::OperatorSnapshotError> {
        fastmcp_core::OperatorSnapshot::capture(&self.executor)
    }
}

impl MemoryClient {
    fn io_turn<'a>(&'a mut self, cx: &'a Cx) -> ClientIo<'a> {
        ClientIo {
            sender: &mut self.sender,
            receiver: &mut self.receiver,
            drive_batch: &mut self.drive_batch,
            executor: &self.executor,
            subscriptions: &mut self.subscriptions,
            cx,
        }
    }

    // Retiring an owner can itself exhaust the deferred control queue.
    // Check for terminal cleanup even when no transport poll is needed.
    fn poll_timeouts(&mut self, cx: &Cx) -> McpResult<()> {
        let io = self.io_turn(cx);
        let result = io.executor.poll_timeouts_at(cx, Instant::now());
        io.subscriptions.discard_failed_events();
        result
    }

    /// Sets the default severity floor advertised on subsequent modern requests.
    /// An explicit request-level floor takes precedence. This is local policy
    /// and does not send a `logging/setLevel` RPC.
    pub fn set_log_level_typed(&mut self, level: crate::LoggingLevel) -> McpResult<()> {
        self.ensure_open()?;
        self.log_level = Some(level);
        Ok(())
    }

    /// Removes the default log request for future operations.
    pub fn clear_log_level(&mut self) {
        self.log_level = None;
    }

    /// Binds an explicitly evaluated outbound policy to this owned
    /// peer. The host supplies its local peer identity; discovery and caller
    /// metadata never grant forwarding authority. Trace-bearing responses are
    /// uncacheable, including if caching is subsequently enabled by the host.
    pub fn set_outbound_trace_context(
        &mut self,
        decision: Option<fastmcp_core::OutboundTraceDecision>,
    ) -> McpResult<()> {
        crate::trace::validate_destination(
            decision.as_ref(),
            if self.sender.is_stdio() {
                fastmcp_core::TraceTransport::Stdio
            } else {
                fastmcp_core::TraceTransport::Memory
            },
            self.session.selected_era(),
            None,
        )?;
        self.subscriptions.final_result_cache.set_trace_uncacheable(
            decision
                .as_ref()
                .is_some_and(|decision| decision.requires_uncacheable_response()),
        );
        self.session.outbound_trace_context = decision;
        Ok(())
    }

    /// Returns the retained policy revision, redacted decision and approved
    /// fields for this peer. No raw caller metadata is retained here.
    pub fn outbound_trace_context(&self) -> Option<&fastmcp_core::OutboundTraceDecision> {
        self.session.outbound_trace_context.as_ref()
    }

    /// Starts configuration for an owned bounded memory endpoint.
    #[must_use]
    pub fn builder(client_info: ClientInfo) -> MemoryClientBuilder {
        MemoryClientBuilder::new(client_info)
    }

    /// Discovers the exact modern peer using only the supplied runtime context.
    pub async fn connect(
        cx: &Cx,
        transport: MemoryTransport,
        client_info: ClientInfo,
        capabilities: ClientCapabilities,
    ) -> McpResult<Self> {
        Self::connect_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            transport,
            client_info,
            capabilities,
        )
        .await
    }

    /// Connects with an explicit request-cancellation token. Failed discovery
    /// closes both owned halves and never retries on this or a fresh endpoint.
    pub async fn connect_with_cancellation(
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: MemoryTransport,
        client_info: ClientInfo,
        capabilities: ClientCapabilities,
    ) -> McpResult<Self> {
        Self::builder(client_info)
            .capabilities(capabilities)
            .connect_with_cancellation(cx, cancellation, transport)
            .await
    }

    /// Discovers a modern peer over caller-owned asynchronous NDJSON handles.
    /// Use the builder form to configure handlers, extensions, or Tasks.
    pub async fn connect_stdio_io<R, W>(
        cx: &Cx,
        reader: R,
        writer: W,
        client_info: ClientInfo,
        capabilities: ClientCapabilities,
    ) -> McpResult<AsyncStdioClient>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::builder(client_info)
            .capabilities(capabilities)
            .connect_stdio_io(cx, reader, writer)
            .await
    }

    async fn connect_configured(
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        transport: MemoryTransport,
        builder: MemoryClientBuilder,
    ) -> McpResult<Self> {
        let (receiver, sender) = io::memory_halves(transport);
        Self::connect_halves(cx, cancellation, receiver, sender, builder).await
    }

    async fn connect_halves(
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        receiver: ClientReceiver,
        sender: ClientSender,
        builder: MemoryClientBuilder,
    ) -> McpResult<Self> {
        checkpoint(cx, cancellation)?;
        let MemoryClientBuilder {
            client_info,
            mut capabilities,
            extension_runtime,
            timeout_policy,
            reverse_request_handlers,
            #[cfg(feature = "apps")]
            mcp_apps_settings,
            #[cfg(feature = "tasks")]
            tasks_enabled,
        } = builder;
        #[cfg(not(feature = "apps"))]
        let mcp_apps_settings = None;
        let configured = extension_runtime
            .as_ref()
            .map(|runtime| runtime.client_wire_extensions())
            .unwrap_or_default();
        if configured.contains_key(TASKS_EXTENSION_NAME) {
            return Err(McpError::invalid_params(
                "Memory Tasks requires the explicit Tasks builder policy",
            ));
        }
        #[cfg(not(feature = "apps"))]
        if configured
            .contains_key(fastmcp_protocol::extensions::official_mcp_apps_extension_id().as_str())
        {
            return Err(McpError::invalid_params(
                "Memory MCP Apps requires the apps feature",
            ));
        }
        #[cfg(feature = "apps")]
        let configured = {
            let mut configured = configured;
            if !extension_runtime
                .as_ref()
                .is_some_and(|runtime| runtime.configures_mcp_apps())
                && let Some(settings) = &mcp_apps_settings
            {
                configured.insert(
                    fastmcp_protocol::extensions::official_mcp_apps_extension_id()
                        .as_str()
                        .to_owned(),
                    settings.to_extension_settings().into_value(),
                );
            }
            configured
        };
        #[cfg(feature = "tasks")]
        let (configured, tasks) = if tasks_enabled {
            let runtime = tasks::MemoryTaskRuntime::new()?;
            let mut configured = configured;
            configured.insert(TASKS_EXTENSION_NAME.to_owned(), serde_json::json!({}));
            (configured, Some(runtime))
        } else {
            (configured, None)
        };
        if capabilities
            .extensions
            .as_ref()
            .is_some_and(|advertised| !advertised.is_empty() && advertised != &configured)
        {
            return Err(McpError::invalid_params(
                "Memory client extension capabilities differ from its configured registry",
            ));
        }
        if extension_runtime.is_some() || !configured.is_empty() {
            capabilities.extensions = Some(configured);
        }
        reverse_request_handlers.derive_modern_capabilities(&mut capabilities);
        let session = ClientSession::try_new(
            client_info,
            capabilities,
            None,
            ServerCapabilities::default(),
            MODERN_PROTOCOL_VERSION.to_owned(),
        )
        .map_err(|_| McpError::internal_error("Modern memory protocol version is unavailable"))?
        .with_client_extension_runtime(extension_runtime.clone())
        .with_mcp_apps_settings(mcp_apps_settings.clone());
        let mut client = Self {
            receiver,
            drive_batch: DriveBatch::default(),
            executor: RequestExecutor::with_external_driver(
                ExternalMemoryTransport,
                ProtocolEra::Modern2026,
                sender.outbound_codec(),
            ),
            sender,
            owner: Arc::new(()),
            session,
            next_id: 1,
            timeout_policy,
            log_level: None,
            reverse_request_handlers,
            subscriptions: subscriptions::MemorySubscriptionRegistry::default(),
            cache_diagnostics: VecDeque::new(),
            #[cfg(feature = "tasks")]
            tasks,
            closed: false,
        };
        let result = client
            .request_core(cx, cancellation, "server/discover", serde_json::json!({}))
            .await?;
        let CoreResult::Final(FinalCoreResult::Discover(discovery)) = result else {
            return Err(McpError::invalid_request(
                "Memory discovery returned another method's result",
            ));
        };
        if !discovery
            .supported_versions()
            .iter()
            .any(|version| version == MODERN_PROTOCOL_VERSION)
        {
            return Err(McpError::invalid_request(
                "Memory peer does not support MCP 2026-07-28",
            ));
        }
        let server_info = discovery
            .server_info()
            .cloned()
            .or_else(|| discovery.compatibility_server_info());
        client.session = ClientSession::try_new(
            client.session.client_info().clone(),
            client.session.client_capabilities().clone(),
            server_info,
            ServerCapabilities::default(),
            MODERN_PROTOCOL_VERSION.to_owned(),
        )
        .map_err(|_| McpError::internal_error("Modern memory session could not be established"))?
        .with_client_extension_runtime(extension_runtime)
        .with_mcp_apps_settings(mcp_apps_settings)
        .with_server_discovery(discovery);
        client
            .session
            .negotiate_client_extensions_after_discovery()?;
        #[cfg(feature = "apps")]
        {
            let activation = if client.session.generic_mcp_apps_configured() {
                client.session.generic_mcp_apps_activation_receipt()
            } else {
                client.session.server_discovery().and_then(|discovery| {
                    crate::session::mcp_apps_activation_receipt(
                        client.session.mcp_apps_settings(),
                        discovery,
                    )
                })
            };
            client.session.set_mcp_apps_activation_receipt(activation);
        }
        #[cfg(feature = "tasks")]
        if let Some(tasks) = &mut client.tasks {
            tasks.negotiate(
                client
                    .session
                    .server_discovery()
                    .expect("discovery was installed before Tasks negotiation"),
            )?;
        }
        Ok(client)
    }

    /// The successfully admitted discovery snapshot retained at connection time.
    #[must_use]
    pub fn server_discovery(&self) -> &ServerDiscoverResult {
        self.session
            .server_discovery()
            .expect("public memory clients completed discovery")
    }

    /// The immutable client identity and capabilities selected at discovery.
    #[must_use]
    pub const fn session(&self) -> &ClientSession {
        &self.session
    }

    /// Whether this owner has closed or its executor has failed terminally.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed || self.executor.terminal_error().is_some()
    }

    /// Whether a request, subscription, or deferred control still owns this
    /// connection. Finish and release those handles before transferring sole
    /// driving ownership to another host. A busy snapshot is conservatively
    /// treated as occupied.
    #[must_use]
    pub fn has_pending_protocol_work(&self) -> bool {
        if Arc::strong_count(&self.owner) != 1 {
            return true;
        }
        fastmcp_core::OperatorSnapshot::capture(&self.executor).map_or(true, |snapshot| {
            snapshot.requests().in_use() != 0 || snapshot.correlations().retained_terminals != 0
        })
    }

    /// Whether this endpoint uses caller-supplied native asynchronous stdio.
    #[must_use]
    pub fn is_native_stdio(&self) -> bool {
        self.sender.is_stdio()
    }

    /// Executes a core gateway request with an admitted downstream identity.
    ///
    /// Only the supplied sampling, elicitation and roots declarations replace
    /// the configured capabilities. All extension advertisements are removed:
    /// this core-only operation cannot activate Tasks or another extension.
    /// Protocol metadata and the configured outbound trace policy remain local;
    /// the connection's identity and capability configuration never changes.
    ///
    /// The host must obtain the identity and reverse declarations from its
    /// admitted request context. They are protocol metadata, not upstream
    /// authentication or permission to use locally configured reverse handlers.
    pub async fn execute_core_for_proxy(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
        implementation: &fastmcp_protocol::common_types::Implementation,
        capabilities: &ClientCapabilities,
    ) -> McpResult<MemoryRequestExecution> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        let parameters =
            self.parameters_for_proxy(parameters, implementation, capabilities, false)?;
        self.execute_prepared_core(
            cx,
            cancellation,
            method,
            parameters,
            self.timeout_policy,
            false,
            Submission::Proxy,
        )
        .await
    }

    fn parameters_for_proxy(
        &self,
        parameters: Value,
        implementation: &fastmcp_protocol::common_types::Implementation,
        capabilities: &ClientCapabilities,
        advertise_tasks: bool,
    ) -> McpResult<Value> {
        let mut parameters = self.parameters_with_tasks(parameters, advertise_tasks)?;
        let mut forwarded = self.session.client_capabilities().clone();
        forwarded.sampling = capabilities.sampling.clone();
        forwarded.elicitation = capabilities.elicitation.clone();
        forwarded.roots = capabilities.roots.clone();
        forwarded.extensions = advertise_tasks
            .then(|| BTreeMap::from([(TASKS_EXTENSION_NAME.to_owned(), serde_json::json!({}))]));
        let metadata = parameters
            .get_mut("_meta")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| McpError::invalid_params("Memory proxy metadata must be an object"))?;
        metadata.insert(
            fastmcp_protocol::FINAL_CLIENT_INFO_META_KEY.to_owned(),
            serde_json::to_value(implementation).map_err(McpError::from)?,
        );
        metadata.insert(
            fastmcp_protocol::FINAL_CLIENT_CAPABILITIES_META_KEY.to_owned(),
            serde_json::to_value(forwarded).map_err(McpError::from)?,
        );
        Ok(parameters)
    }

    /// Admits explicit gateway metadata without accepting its extension claims
    /// as local activation. The caller has already admitted the operation's
    /// Tasks profile when `advertise_tasks` is true.
    fn parameters_with_proxy_metadata(
        &self,
        mut parameters: Value,
        mut metadata: FinalRequestMeta,
        advertise_tasks: bool,
    ) -> McpResult<Value> {
        if metadata.protocol_version != MODERN_PROTOCOL_VERSION {
            return Err(McpError::invalid_params(
                "Memory proxy metadata requires the selected modern protocol",
            ));
        }
        let extensions = metadata.client_capabilities.extensions.as_ref();
        if extensions.is_some_and(|extensions| {
            extensions.iter().any(|(name, settings)| {
                !advertise_tasks
                    || name != TASKS_EXTENSION_NAME
                    || !settings.as_object().is_some_and(serde_json::Map::is_empty)
            })
        }) || (advertise_tasks
            && extensions.is_none_or(|extensions| !extensions.contains_key(TASKS_EXTENSION_NAME)))
        {
            return Err(McpError::invalid_params(
                "Memory proxy metadata may advertise only its admitted Tasks profile",
            ));
        }
        metadata.additional_metadata.retain(|key, _| {
            key == "progressToken" || key == fastmcp_protocol::FINAL_LOG_LEVEL_META_KEY
        });
        if let Some(marker) = metadata.additional_metadata.get("progressToken") {
            serde_json::from_value::<fastmcp_protocol::ProgressMarker>(marker.clone())
                .map_err(|_| McpError::invalid_params("Invalid Memory proxy progress token"))?;
        }
        if let Some(level) = metadata
            .additional_metadata
            .get(fastmcp_protocol::FINAL_LOG_LEVEL_META_KEY)
        {
            serde_json::from_value::<crate::LoggingLevel>(level.clone())
                .map_err(|_| McpError::invalid_params("Invalid Memory proxy log level"))?;
        }
        let implementation = metadata
            .client_info
            .clone()
            .unwrap_or_else(|| self.session.modern_client_implementation());
        let encoded = serde_json::to_value(&metadata).map_err(McpError::from)?;
        parameters
            .as_object_mut()
            .ok_or_else(|| McpError::invalid_params("Memory proxy parameters must be an object"))?
            .insert("_meta".to_owned(), encoded);
        self.parameters_for_proxy(
            parameters,
            &implementation,
            &metadata.client_capabilities,
            advertise_tasks,
        )
    }

    /// Starts one ordinary typed core operation. The returned handle owns an
    /// actual committed request. A native send reserves bounded correlation
    /// before writing and arms its response clocks only after a complete flush.
    /// Dropping an unsent send releases its reservation without cancellation;
    /// abandoning a partial native frame terminates the connection.
    pub async fn execute_core(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
    ) -> McpResult<MemoryRequestExecution> {
        self.execute_core_with_timeout_policy(
            cx,
            cancellation,
            method,
            parameters,
            self.timeout_policy,
        )
        .await
    }

    /// Uses stricter bounded idle and absolute response deadlines for one call.
    /// Both start at actual channel publication, never at capacity reservation.
    pub async fn execute_core_with_timeout_policy(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
        timeout_policy: RequestTimeoutPolicy,
    ) -> McpResult<MemoryRequestExecution> {
        self.execute_core_admitted(
            cx,
            cancellation,
            method,
            parameters,
            timeout_policy,
            false,
            None,
        )
        .await
    }

    async fn execute_core_admitted(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
        timeout_policy: RequestTimeoutPolicy,
        allow_tasks: bool,
        attempt: Option<&mut SubmissionAttempt>,
    ) -> McpResult<MemoryRequestExecution> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        RequestTimeoutPolicy::new(
            timeout_policy.idle_timeout(),
            timeout_policy.absolute_timeout(),
        )?;
        if timeout_policy.idle_timeout() > self.timeout_policy.idle_timeout()
            || timeout_policy.absolute_timeout() > self.timeout_policy.absolute_timeout()
        {
            return Err(McpError::invalid_params(
                "Memory execution timeout exceeds the client policy",
            ));
        }
        if method == "subscriptions/listen" {
            return Err(McpError::invalid_params(
                "Ordinary memory execution cannot open a subscription",
            ));
        }
        let discovery_tasks = {
            #[cfg(feature = "tasks")]
            {
                method == "server/discover" && self.tasks.is_some()
            }
            #[cfg(not(feature = "tasks"))]
            {
                false
            }
        };
        let parameters = self.parameters_with_tasks(parameters, allow_tasks || discovery_tasks)?;
        self.execute_prepared_core(
            cx,
            cancellation,
            method,
            parameters,
            timeout_policy,
            allow_tasks,
            attempt.map_or(Submission::Direct, Submission::Tracked),
        )
        .await
    }

    async fn execute_prepared_core(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
        timeout_policy: RequestTimeoutPolicy,
        allow_tasks: bool,
        submission: Submission<&mut SubmissionAttempt>,
    ) -> McpResult<MemoryRequestExecution> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        if method == "subscriptions/listen" {
            return Err(McpError::invalid_params(
                "Ordinary memory execution cannot open a subscription",
            ));
        }
        let request = CoreRequest::decode(ProtocolEra::Modern2026, method, Some(&parameters))
            .map_err(|_| McpError::invalid_params("Invalid modern memory core request"))?;
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| McpError::internal_error("Memory request IDs exhausted"))?;
        let mut wire = JsonRpcRequest::new(method, Some(parameters), self.next_id);
        self.sender.check_request(&wire)?;
        let deadline = Instant::now() + SEND_ADMISSION_TIMEOUT;
        let deferred = self.sender.is_stdio();
        let (publication, slot) = match submission {
            Submission::Tracked(attempt) => (
                Submission::Tracked(&attempt.publication),
                Some(&mut attempt.execution),
            ),
            Submission::Direct => (Submission::Direct, None),
            Submission::Proxy => (Submission::Proxy, None),
        };
        let inner = loop {
            self.flush_controls(cx, cancellation, deadline).await?;
            let mut io = self.io_turn(cx);
            let executor = io.executor;
            let (permit, receiver) = reserve_capacity(&mut io, cancellation, deadline).await?;
            let mut queued = 0;
            let committed = if deferred {
                executor.prepare_external(
                    cx,
                    cancellation,
                    wire,
                    ExternalExecutionPolicy::Request(timeout_policy),
                    |message| permit.send(message),
                )?
            } else {
                executor.execute_external(
                    cx,
                    cancellation,
                    wire,
                    timeout_policy,
                    |message| {
                        queued = permit.send_memory_request(receiver, message)?;
                        if let Submission::Tracked(observation) = publication {
                            observation.mark_published();
                        }
                        Ok(())
                    },
                )?
            };
            match committed {
                // A sibling retired during the capacity wait. The unused
                // permit aborts before we flush its control and try again.
                ControlFlow::Continue(unsent) => wire = unsent,
                ControlFlow::Break(inner) => {
                    executor.exclude_queued_notifications(queued);
                    break inner;
                }
            }
        };
        // Install ownership before the first poll that can route a reply.
        // Dropping the send must not release an already elected Task receipt.
        let mut local = None;
        let slot = slot.unwrap_or(&mut local);
        let execution = slot.insert(MemoryRequestExecution {
            owner: Arc::clone(&self.owner),
            inner,
            request,
            allow_tasks,
            received_at: None,
            finished: false,
        });
        let flushed = self
            .flush_staged_checked(cx, cancellation, deadline, &mut || Ok(()), publication)
            .await;
        if let Err(error) = flushed {
            // The write guard still closes the connection. Only this exact
            // execution can yield its buffered response for typed admission.
            if !allow_tasks || method != "tools/call" || !execution.has_final_response() {
                return Err(error);
            }
        } else if deferred {
            self.executor
                .confirm_external_commit(&mut execution.inner)?;
        }
        self.next_id = next_id;
        slot.take()
            .ok_or_else(|| McpError::internal_error("Missing staged request execution"))
    }

    /// Publishes one negotiated client-to-server extension request.
    ///
    /// The method, direction and exact extension owner must be active before
    /// waiting for channel capacity. Local protocol metadata always replaces
    /// conflicting caller metadata. The returned handle owns the same bounded
    /// correlation, progress and cancellation machinery as ordinary requests.
    pub async fn execute_final_extension(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        extension_id: &ExtensionId,
        method: &str,
        parameters: Value,
    ) -> McpResult<MemoryExtensionExecution> {
        self.execute_final_extension_with_timeout_policy(
            cx,
            cancellation,
            extension_id,
            method,
            parameters,
            self.timeout_policy,
        )
        .await
    }

    /// Uses stricter response deadlines for one admitted extension request.
    ///
    /// Both deadlines begin at actual publication. Dropping or cancelling a
    /// capacity wait publishes nothing and consumes no request ID or waiter.
    pub async fn execute_final_extension_with_timeout_policy(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        extension_id: &ExtensionId,
        method: &str,
        parameters: Value,
        timeout_policy: RequestTimeoutPolicy,
    ) -> McpResult<MemoryExtensionExecution> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        RequestTimeoutPolicy::new(
            timeout_policy.idle_timeout(),
            timeout_policy.absolute_timeout(),
        )?;
        if timeout_policy.idle_timeout() > self.timeout_policy.idle_timeout()
            || timeout_policy.absolute_timeout() > self.timeout_policy.absolute_timeout()
        {
            return Err(McpError::invalid_params(
                "Memory execution timeout exceeds the client policy",
            ));
        }
        let admission = self
            .session
            .admit_final_extension_method(extension_id, method)?;
        // The server revalidates its full negotiated extension set on every
        // extension request. Retain an explicitly negotiated Tasks advertisement
        // here; the separate immutable result receipt still admits only this
        // custom extension's result families, never a Task result.
        #[cfg(feature = "tasks")]
        let advertise_tasks = self.tasks_active();
        #[cfg(not(feature = "tasks"))]
        let advertise_tasks = false;
        let parameters = self.parameters_with_tasks(parameters, advertise_tasks)?;
        self.execute_admitted_extension(
            cx,
            cancellation,
            method,
            parameters,
            timeout_policy,
            admission,
        )
        .await
    }

    async fn execute_admitted_extension(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
        timeout_policy: RequestTimeoutPolicy,
        admission: ClientExtensionResultAdmission,
    ) -> McpResult<MemoryExtensionExecution> {
        self.execute_admitted_extension_checked(
            cx,
            cancellation,
            method,
            parameters,
            timeout_policy,
            admission,
            Submission::Direct,
            || Ok(()),
        )
        .await
    }

    /// Revalidates retained operation authority at the publication boundary.
    /// A full channel may outlive authority that was valid at initial admission.
    async fn execute_admitted_extension_checked<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        mut parameters: Value,
        timeout_policy: RequestTimeoutPolicy,
        admission: ClientExtensionResultAdmission,
        publication: Submission<&io::PublicationObservation>,
        mut before_send: F,
    ) -> McpResult<MemoryExtensionExecution>
    where
        F: FnMut() -> McpResult<()>,
    {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        before_send()?;
        crate::trace::apply_parameters(
            &mut parameters,
            self.session.outbound_trace_context.as_ref(),
        );
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| McpError::internal_error("Memory request IDs exhausted"))?;
        let mut wire = JsonRpcRequest::new(method, Some(parameters), self.next_id);
        self.sender.check_request(&wire)?;
        let deadline = Instant::now() + SEND_ADMISSION_TIMEOUT;
        let deferred = self.sender.is_stdio();
        let mut inner = loop {
            self.flush_controls(cx, cancellation, deadline).await?;
            let mut io = self.io_turn(cx);
            let executor = io.executor;
            let (permit, receiver) = reserve_capacity(&mut io, cancellation, deadline).await?;
            let mut queued = 0;
            before_send()?;
            let committed = if deferred {
                executor.prepare_external(
                    cx,
                    cancellation,
                    wire,
                    ExternalExecutionPolicy::Extension(timeout_policy, admission.clone()),
                    |message| permit.send(message),
                )?
            } else {
                executor.execute_external_extension(
                    cx,
                    cancellation,
                    wire,
                    timeout_policy,
                    admission.clone(),
                    |message| {
                        queued = permit.send_memory_request(receiver, message)?;
                        Ok(())
                    },
                )?
            };
            match committed {
                ControlFlow::Continue(unsent) => wire = unsent,
                ControlFlow::Break(inner) => {
                    executor.exclude_queued_notifications(queued);
                    break inner;
                }
            }
        };
        self.flush_staged_checked(cx, cancellation, deadline, &mut before_send, publication)
            .await?;
        if deferred {
            self.executor.confirm_external_commit(&mut inner)?;
        }
        self.next_id = next_id;
        Ok(MemoryExtensionExecution {
            owner: Arc::clone(&self.owner),
            inner,
            raw_result_source: None,
            finished: false,
        })
    }

    /// Publishes one extension notification with fresh local activation proof.
    ///
    /// Notification metadata remains distinct from request metadata. The
    /// configured descriptor chooses the proof field; conflicting supplied
    /// proof or malformed metadata is refused before waiting for capacity.
    /// Request-shaped open metadata remains inert and grants no authority.
    /// Successful publication allocates no request ID, response waiter or
    /// correlation slot and does not wait for a response. Pending controls
    /// retain priority, while incoming responses continue to be routed during
    /// capacity waits. Cancelling or dropping an unsent wait has no wire effect.
    pub async fn notify_final_extension(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        extension_id: &ExtensionId,
        method: &str,
        parameters: Value,
    ) -> McpResult<()> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        let parameters =
            self.session
                .prepare_final_extension_notification(extension_id, method, parameters)?;
        let mut wire = JsonRpcRequest::notification(method, Some(parameters));
        self.sender.check_request(&wire)?;
        let deadline = Instant::now() + SEND_ADMISSION_TIMEOUT;
        loop {
            self.flush_controls(cx, cancellation, deadline).await?;
            let mut io = self.io_turn(cx);
            let executor = io.executor;
            let (permit, _) = reserve_capacity(&mut io, cancellation, deadline).await?;
            let published = executor.send_external_notification(cx, cancellation, wire, |message| {
                permit.send(message)
            })?;
            match published {
                ControlFlow::Continue(unsent) => wire = unsent,
                ControlFlow::Break(()) => break,
            }
        }
        self.flush_staged(cx, cancellation, deadline).await
    }

    /// Drives this connection until one event for the selected handle is ready.
    /// Other handles retain their correlated outcomes. Dropping this *wait*
    /// preserves the execution; dropping the execution itself cancels it.
    /// A stopped current waiter retires a pending execution before buffered
    /// events are returned. An already elected terminal outcome is preserved.
    pub async fn next_event(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemoryRequestExecution,
    ) -> McpResult<Option<MemoryRequestEvent>> {
        self.next_event_observed(cx, cancellation, execution, None)
            .await
    }

    /// Drives one execution while observing admitted connection notifications.
    ///
    /// The observer consumes identifier-free logs and unmatched notifications
    /// admitted while this was the sole published, pending request. Independent
    /// subscriptions can remain open. Earlier, later and ambiguous notifications
    /// stay in [`Self::take_server_notifications`]. This includes frames queued
    /// at the pre-send Memory snapshot and native lines whose prefix was read
    /// before publication. Stopping a wait leaves undelivered notifications
    /// queued. This window cannot prove the origin of a log or
    /// extend a deadline. Hosts must hold exclusive connection custody before
    /// associating logs with a request. Concurrent executions should use
    /// [`Self::next_event`] instead.
    /// Matching progress still arrives as [`MemoryRequestEvent::Notification`].
    pub async fn next_event_with_server_notifications(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemoryRequestExecution,
        on_notification: &mut (dyn FnMut(JsonRpcRequest) + Send),
    ) -> McpResult<Option<MemoryRequestEvent>> {
        self.next_event_observed(cx, cancellation, execution, Some(on_notification))
            .await
    }

    /// Takes an already routed core result without driving the transport or
    /// invoking callbacks. The executor checks both the owner and generation.
    fn try_take_core_result(
        &mut self,
        execution: &mut MemoryRequestExecution,
    ) -> McpResult<Option<Box<CoreResult>>> {
        let Some((response, source, _, received_at)) = self
            .executor
            .try_take_received_response(&mut execution.inner)?
        else {
            return Ok(None);
        };
        execution.finished = true;
        execution.received_at = Some(received_at);
        let (result, diagnostic) = decode_response(
            &execution.request,
            response,
            source.as_deref(),
            execution.allow_tasks,
        )?;
        if let Some(diagnostic) = diagnostic {
            if self.cache_diagnostics.len() == MAX_DIAGNOSTICS {
                self.cache_diagnostics.pop_front();
            }
            self.cache_diagnostics.push_back(diagnostic);
        }
        Ok(Some(Box::new(result)))
    }

    async fn next_event_observed(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemoryRequestExecution,
        mut on_notification: Option<&mut (dyn FnMut(JsonRpcRequest) + Send)>,
    ) -> McpResult<Option<MemoryRequestEvent>> {
        self.ensure_owner(execution)?;
        if execution.finished {
            return Ok(None);
        }
        loop {
            let maintenance = self.poll_timeouts(cx);
            // Reconcile this waiter's lifetime before yielding buffered events.
            // Cancellation cannot replace an already elected terminal outcome.
            let stopped = checkpoint(cx, cancellation).is_err();
            if stopped {
                let cancelled = self.io_turn(cx).executor.cancel(cx, &mut execution.inner);
                if execution.inner.terminal_error().is_none() {
                    cancelled?;
                }
            }
            if let Some(error) = execution.inner.terminal_error() {
                execution.finished = true;
                // Consume the selected terminal receipt exactly once.
                let _ = self.executor.try_take_response(&mut execution.inner);
                return Err(error);
            }
            if !stopped
                && let Some(observer) = on_notification.as_mut()
                && self
                    .drive_batch
                    .observe_one(&mut execution.inner, None, |notification| {
                        observer(notification);
                        Ok(())
                    })
                    .await?
            {
                continue;
            }
            // A sibling may already have driven the entire stream. Yield
            // before taking the next item, then check both lifetimes again.
            if self.drive_batch.is_full() && execution.inner.has_stream_notification() {
                self.drive_batch.yield_now().await;
                continue;
            }
            if let Some(notification) = execution.inner.pop_stream_notification() {
                self.drive_batch.turns += 1;
                return Ok(Some(MemoryRequestEvent::Notification(notification)));
            }
            if let Some(result) = self.try_take_core_result(execution)? {
                return Ok(Some(MemoryRequestEvent::Result(result)));
            }
            maintenance?;
            self.ensure_open()?;
            // One drive turn always returns after a frame or maintenance
            // tick. Even a blocked cancellation write cannot hide a result
            // or timeout already elected for this selected owner.
            if let Err(error) = self.drive_once(cx, cancellation).await {
                // A failed read/write retires owners before returning its
                // driver error. Consume this owner's elected failure above,
                // preserving an earlier cancellation and exactly-once events.
                if execution.inner.terminal_error().is_some() {
                    continue;
                }
                if error.code == McpErrorCode::RequestCancelled {
                    let cancelled = self.io_turn(cx).executor.cancel(cx, &mut execution.inner);
                    if execution.inner.terminal_error().is_none() {
                        cancelled?;
                    }
                } else {
                    return Err(error);
                }
            }
        }
    }

    /// Drives the shared connection until this extension handle has one event.
    ///
    /// Results are admitted against the authority frozen before this request's
    /// publication, including ownership of non-core result discriminators.
    /// A result or terminal error is consumed once; subsequent calls return
    /// `None`. Dropping this wait preserves the execution and sibling results.
    /// A stopped current waiter retires a pending execution before buffered
    /// events are returned. An already elected terminal outcome is preserved.
    pub async fn next_extension_event(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemoryExtensionExecution,
    ) -> McpResult<Option<MemoryExtensionEvent>> {
        self.next_extension_event_observed(cx, cancellation, execution, None)
            .await
    }

    async fn next_extension_event_observed(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemoryExtensionExecution,
        mut on_log: Option<&mut (dyn FnMut(JsonRpcRequest) -> McpResult<()> + Send)>,
    ) -> McpResult<Option<MemoryExtensionEvent>> {
        self.ensure_extension_owner(execution)?;
        if execution.finished {
            return Ok(None);
        }
        loop {
            let maintenance = self.poll_timeouts(cx);
            // Reconcile this waiter's lifetime before yielding buffered events.
            // Cancellation cannot replace an already elected terminal outcome.
            let stopped = checkpoint(cx, cancellation).is_err();
            if stopped {
                let cancelled = self.io_turn(cx).executor.cancel(cx, &mut execution.inner);
                if execution.inner.terminal_error().is_none() {
                    cancelled?;
                }
            }
            if let Some(error) = execution.inner.terminal_error() {
                execution.finished = true;
                let _ = self.executor.try_take_response(&mut execution.inner);
                return Err(error);
            }
            if !stopped
                && let Some(observer) = on_log.as_mut()
                && self
                    .drive_batch
                    .observe_one(&mut execution.inner, Some("notifications/message"), observer)
                    .await?
            {
                continue;
            }
            if self.drive_batch.is_full() && execution.inner.has_stream_notification() {
                self.drive_batch.yield_now().await;
                continue;
            }
            if let Some(notification) = execution.inner.pop_stream_notification() {
                self.drive_batch.turns += 1;
                return Ok(Some(MemoryExtensionEvent::Notification(notification)));
            }
            if let Some((response, source)) = self
                .executor
                .try_take_response_with_raw_result(&mut execution.inner)?
            {
                execution.finished = true;
                let result = response_result(response)?;
                let source = source.ok_or_else(|| {
                    McpError::invalid_request(
                        "Memory extension response omitted exact result source",
                    )
                })?;
                execution.raw_result_source = Some(source);
                return Ok(Some(MemoryExtensionEvent::Result(result)));
            }
            maintenance?;
            self.ensure_open()?;
            if let Err(error) = self.drive_once(cx, cancellation).await {
                if execution.inner.terminal_error().is_some() {
                    continue;
                }
                if error.code == McpErrorCode::RequestCancelled {
                    let cancelled = self.io_turn(cx).executor.cancel(cx, &mut execution.inner);
                    if execution.inner.terminal_error().is_none() {
                        cancelled?;
                    }
                } else {
                    return Err(error);
                }
            }
        }
    }

    /// Completes one admitted extension call without consuming sibling results.
    ///
    /// Use execute/next_extension_event to observe progress or retain the exact
    /// result source through [`MemoryExtensionExecution::raw_result_source`].
    pub async fn request_final_extension(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        extension_id: &ExtensionId,
        method: &str,
        parameters: Value,
    ) -> McpResult<Value> {
        let mut execution = self
            .execute_final_extension(cx, cancellation, extension_id, method, parameters)
            .await?;
        loop {
            match self
                .next_extension_event(cx, cancellation, &mut execution)
                .await?
            {
                Some(MemoryExtensionEvent::Result(result)) => return Ok(result),
                Some(MemoryExtensionEvent::Notification(_)) => {}
                None => {
                    return Err(McpError::internal_error(
                        "Memory extension execution ended without its result",
                    ));
                }
            }
        }
    }

    /// Completes one core call, retaining valid progress in its owned handle
    /// until consumed. Use execute/next_event to observe progress incrementally.
    pub async fn request_core(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
    ) -> McpResult<CoreResult> {
        self.request_core_with_receipt(cx, cancellation, method, parameters)
            .await
            .map(|(result, _)| result)
    }

    async fn request_core_with_receipt(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
    ) -> McpResult<(CoreResult, Instant)> {
        let mut execution = self
            .execute_core(cx, cancellation, method, parameters)
            .await?;
        loop {
            match self.next_event(cx, cancellation, &mut execution).await? {
                Some(MemoryRequestEvent::Result(result)) => {
                    let receipt = execution.received_at.ok_or_else(|| {
                        McpError::internal_error("Memory result lost its ingress time")
                    })?;
                    return Ok((*result, receipt));
                }
                Some(MemoryRequestEvent::Notification(_)) => {}
                None => {
                    return Err(McpError::internal_error(
                        "Memory execution ended without its result",
                    ));
                }
            }
        }
    }

    /// Lists one tools page without projecting away modern result metadata.
    pub async fn list_tools(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        cursor: Option<&str>,
    ) -> McpResult<CoreResult> {
        let parameters = cursor.map_or_else(
            || serde_json::json!({}),
            |cursor| serde_json::json!({"cursor": cursor}),
        );
        self.cached_core_request(
            cx,
            cancellation,
            "tools/list",
            parameters,
            FinalCachePolicy::Reuse,
        )
        .await
        .map(|(result, _)| result)
    }

    /// Completes a prompt argument or resource-template variable in MCP 2026-07-28.
    /// The caller owns cancellation, and the result retains its original wire metadata.
    pub async fn complete(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: crate::CompletionParams,
    ) -> McpResult<CoreResult> {
        let parameters = serde_json::to_value(params)
            .map_err(|_| McpError::invalid_params("Invalid Memory completion parameters"))?;
        self.request_core(
            cx,
            cancellation,
            fastmcp_protocol::methods::COMPLETION_COMPLETE,
            parameters,
        )
        .await
    }

    /// Calls a tool, following input-required results through installed handlers.
    ///
    /// [`MemoryClientBuilder::reverse_request_handlers`] enables continuations
    /// under one originating caller and absolute operation deadline. Without
    /// modern handlers, an input-required outcome is returned directly.
    pub async fn call_tool(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        name: &str,
        arguments: Value,
    ) -> McpResult<CoreResult> {
        self.follow_installed_mrtr(
            cx,
            cancellation,
            "tools/call",
            serde_json::json!({"name": name, "arguments": arguments}),
        )
        .await
    }

    /// Elects local cancellation without waiting for observer/peer capacity.
    /// Its control remains bounded and owned until the next drive commits it.
    pub fn cancel(&mut self, cx: &Cx, execution: &mut MemoryRequestExecution) -> McpResult<()> {
        self.ensure_owner(execution)?;
        if !execution.finished {
            self.io_turn(cx).executor.cancel(cx, &mut execution.inner)?;
        }
        Ok(())
    }

    /// Elects cancellation for one extension request without waiting for capacity.
    pub fn cancel_extension(
        &mut self,
        cx: &Cx,
        execution: &mut MemoryExtensionExecution,
    ) -> McpResult<()> {
        self.ensure_extension_owner(execution)?;
        if !execution.finished {
            self.io_turn(cx).executor.cancel(cx, &mut execution.inner)?;
        }
        Ok(())
    }

    /// Returns connection-level notifications without guessing a request owner.
    /// In particular, identifier-free logs and unmatched progress do not become
    /// another request's callback or extend any response deadline.
    /// Draining releases this queue's 1,024-message and 16 MiB serialized
    /// JSON budget independently of the unmatched response queue.
    pub fn take_server_notifications(&mut self) -> Vec<JsonRpcRequest> {
        self.executor.take_notifications()
    }

    /// Drains buffered unmatched responses in arrival order without reading
    /// the transport or consuming any request's result.
    ///
    /// Unknown IDs and duplicates of completed requests can appear here.
    /// Late replies to cancelled requests are discarded while their tombstones
    /// remain active. Exceeding 1,024 queued replies or 16 MiB of serialized
    /// JSON fails the connection. Treat returned peer payloads as sensitive.
    pub fn take_uncorrelated_responses(&mut self) -> Vec<JsonRpcResponse> {
        self.executor.take_uncorrelated_responses()
    }

    /// Flushes deferred cancellation controls on the caller's runtime.
    ///
    /// Use this after retiring an execution when cancellation must reach the
    /// peer before another operation starts. Cleanup has a 250ms ceiling and
    /// retains the supplied context's cancellation and deadline authority. If
    /// delivery fails, both transport halves close so an ambiguous connection
    /// cannot be reused. No background cleanup or replacement context is made.
    pub async fn flush_deferred_controls(&mut self, cx: &Cx) -> McpResult<()> {
        if let Err(error) = self.ensure_open() {
            let _ = self.close(cx);
            return Err(error);
        }
        let result = self
            .flush_controls(
                cx,
                &McpRequestCancellation::new(),
                Instant::now() + Duration::from_millis(250),
            )
            .await;
        if result.is_err() {
            let _ = self.close(cx);
        }
        result
    }

    /// Takes bounded local cancellation indications; these are not wire logs.
    pub fn take_cancellation_events(&mut self) -> Vec<CancellationRequested> {
        self.executor.take_cancellation_events()
    }

    /// Reports missing/negative peer cache TTLs normalized to zero freshness.
    pub fn take_cache_ttl_diagnostics(&mut self) -> Vec<FinalCacheTtlDiagnostic> {
        self.cache_diagnostics.drain(..).collect()
    }

    /// Whether complete catalog/resource results are cached on this connection.
    ///
    /// Raw `request_core` and execution handles always send their request.
    /// Tool calls, prompt retrieval, input-required results and continuations
    /// are never cached. A peer's public hint never shares an entry with a
    /// different Memory client or connection.
    #[must_use]
    pub const fn final_result_cache_enabled(&self) -> bool {
        self.subscriptions.final_result_cache.is_enabled()
    }

    /// Enables or disables high-level complete-result caching.
    ///
    /// Disabling retains entries without pausing their original expiry or
    /// notification invalidation. Use `clear_final_result_cache` to erase them.
    pub fn set_final_result_cache_enabled(&mut self, enabled: bool) {
        self.subscriptions.final_result_cache.set_enabled(enabled);
    }

    /// Returns bounded cache counters without result or parameter labels.
    #[must_use]
    pub const fn final_result_cache_stats(&self) -> FinalCacheStats {
        self.subscriptions.final_result_cache.stats()
    }

    /// Discards every complete result retained by this live connection.
    pub fn clear_final_result_cache(&mut self) {
        self.subscriptions.final_result_cache.clear();
    }

    /// Closes both channel directions and retires every request immediately.
    /// Channel closure is the cancellation boundary; queued controls are not
    /// misreported as wire sends, and a full peer queue cannot delay teardown.
    pub fn close(&mut self, cx: &Cx) -> McpResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.clear_final_result_cache();
        let result = self.executor.shutdown(cx);
        self.subscriptions.discard_failed_events();
        let receive = self.receiver.close(cx).map_err(transport_error_to_mcp);
        let send = self.sender.close(cx).map_err(transport_error_to_mcp);
        result.and(receive).and(send)
    }

    fn ensure_open(&mut self) -> McpResult<()> {
        // A detached request can overflow the control queue in Drop. Only
        // the client owns the endpoints and cache, so retire both here.
        self.check_open().inspect_err(|_| {
            release_failed_connection(
                &mut self.sender,
                &mut self.receiver,
                &mut self.subscriptions,
            );
        })
    }

    fn check_open(&self) -> McpResult<()> {
        if self.closed {
            return Err(McpError::internal_error("Memory client is closed"));
        }
        self.executor.terminal_error().map_or(Ok(()), Err)
    }

    /// The caller supplies only one of the high-level methods' fixed typed
    /// parameter shapes. Raw/extension requests never enter this adapter.
    async fn cached_core_request(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: &str,
        parameters: Value,
        cache_policy: FinalCachePolicy,
    ) -> McpResult<(CoreResult, Option<FinalCachePageState>)> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        let core_parameters = self.parameters_with_tasks(parameters.clone(), false)?;
        let request = CoreRequest::decode(ProtocolEra::Modern2026, method, Some(&core_parameters))
            .map_err(|_| McpError::invalid_params("Invalid Memory cacheable request parameters"))?;
        let Some(result_set) = cache_policy.result_set(&request) else {
            return self
                .request_core(cx, cancellation, method, parameters)
                .await
                .map(|result| (result, None));
        };
        let mut semantic_parameters = parameters.clone();
        let object = semantic_parameters
            .as_object_mut()
            .ok_or_else(|| McpError::invalid_params("Memory cache parameters must be an object"))?;
        let cursor = object
            .remove("cursor")
            .and_then(|cursor| cursor.as_str().map(str::to_owned));
        // High-level callers cannot inject arbitrary metadata. The framework
        // adds only immutable capabilities/extensions and observation identity;
        // those capabilities/settings are separate key dimensions below.
        object.remove("_meta");
        let key = FinalCacheKey::new(
            "memory",
            MODERN_PROTOCOL_VERSION,
            serde_json::to_string(self.session.client_capabilities())
                .map_err(|_| McpError::internal_error("Invalid Memory cache capabilities"))?,
            serde_json::to_string(&self.session.client_extension_wire_settings())
                .map_err(|_| McpError::internal_error("Invalid Memory cache extension settings"))?,
            method,
            serde_json::to_string(&semantic_parameters)
                .map_err(|_| McpError::internal_error("Invalid Memory cache parameters"))?,
            cursor,
            crate::FINAL_CACHE_POLICY_REVISION,
            crate::FINAL_CACHE_EXTENSION_REVISION,
            crate::FINAL_CACHE_REPRESENTATION_POLICY_REVISION,
            crate::FINAL_CACHE_LIMITS_POLICY_REVISION,
            // This owner is never moved to another connection or exported.
            CachePartitionKey::new("memory-client-connection"),
            result_set.clone(),
        );
        let origin = cache_policy.cursor_origin(&self.subscriptions.final_result_cache, &key);
        let mut miss = Some(FinalCacheMiss::Disabled);
        if matches!(cache_policy, FinalCachePolicy::Reuse) {
            // Probe without counting a hit: queued invalidations may retire
            // this candidate before its one real lookup. A cold request does
            // not need an ingress drain before ordinary send admission.
            let candidate = self
                .subscriptions
                .final_result_cache
                .has_fresh_entry_at(&key, Instant::now());
            if !candidate || self.drain_ready_cache_frames(cx, cancellation).await? {
                // The idle probe can stop its caller. Avoid cloning a page
                // and charging a hit for a lookup already cancelled.
                checkpoint(cx, cancellation)?;
                match self
                    .subscriptions
                    .final_result_cache
                    .lookup_page_at(&key, Instant::now())
                {
                    FinalCachePageLookup::Fresh(page) => {
                        checkpoint(cx, cancellation)?;
                        return Ok((
                            page.result,
                            Some(FinalCachePageState {
                                generation: page.generation,
                                scope: page.scope,
                                miss: None,
                            }),
                        ));
                    }
                    FinalCachePageLookup::Miss(reason) => miss = Some(reason),
                }
            }
        }
        let generation = self
            .subscriptions
            .final_result_cache
            .begin_fetch(&result_set);
        let (result, receipt) = match self
            .request_core_with_receipt(cx, cancellation, method, parameters)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                if error.code == McpErrorCode::InvalidParams
                    && let Some(origin) = origin
                {
                    self.subscriptions
                        .final_result_cache
                        .invalidate_rejected_cursor(origin);
                }
                return Err(error);
            }
        };
        checkpoint(cx, cancellation)?;
        let scope = final_cache_hints(&result).map(|(_, scope)| scope);
        self.subscriptions.final_result_cache.insert_if_current_at(
            key,
            generation,
            result.clone(),
            receipt,
        );
        Ok((
            result,
            scope.map(|scope| FinalCachePageState {
                generation,
                scope,
                miss,
            }),
        ))
    }

    /// Returns true only after observing idle ingress. A partial stdio line
    /// may already contain an invalidation, so let ordinary request processing
    /// finish reading it before returning a result.
    async fn drain_ready_cache_frames(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> McpResult<bool> {
        for _ in 0..MAX_CACHE_INGRESS_FRAMES {
            // A stream of cache hits can stay ready indefinitely. Yield
            // before probing so a newly queued invalidation still wins.
            self.drive_batch.before_turn().await;
            checkpoint(cx, cancellation)?;
            self.poll_timeouts(cx)?;
            self.ensure_open()?;
            let io = self.io_turn(cx);
            if io.executor.has_external_controls(cx)? {
                // The ordinary send path flushes controls under its existing
                // cancellation/deadline contract before publishing new work.
                return Ok(false);
            }
            let received = {
                let mut receiving = pin!(io.receiver.recv_with_source_async(cx));
                poll_fn(|task| Poll::Ready(receiving.as_mut().poll(task))).await
            };
            match received {
                Poll::Pending => return Ok(io.receiver.idle_after_pending()),
                Poll::Ready(Ok(frame)) => {
                    admit_frame(io.executor, io.subscriptions, cx, frame)?;
                }
                Poll::Ready(Err(TransportError::Cancelled)) => {
                    return Err(McpError::request_cancelled());
                }
                Poll::Ready(Err(error)) => {
                    return Err(fail_transport(io.executor, io.subscriptions, error));
                }
            }
        }
        Ok(false)
    }

    fn ensure_owner(&self, execution: &MemoryRequestExecution) -> McpResult<()> {
        if !Arc::ptr_eq(&self.owner, &execution.owner) {
            return Err(McpError::invalid_params(
                "Memory execution belongs to another client",
            ));
        }
        Ok(())
    }

    fn ensure_extension_owner(&self, execution: &MemoryExtensionExecution) -> McpResult<()> {
        if !Arc::ptr_eq(&self.owner, &execution.owner) {
            return Err(McpError::invalid_params(
                "Memory extension execution belongs to another client",
            ));
        }
        Ok(())
    }

    fn parameters_with_tasks(
        &self,
        mut parameters: Value,
        advertise_tasks: bool,
    ) -> McpResult<Value> {
        let object = parameters.as_object_mut().ok_or_else(|| {
            McpError::invalid_params("Memory request parameters must be an object")
        })?;
        let mut capabilities = self.session.client_capabilities().clone();
        if !advertise_tasks && let Some(extensions) = &mut capabilities.extensions {
            extensions.remove(TASKS_EXTENSION_NAME);
        }
        #[cfg(feature = "apps")]
        if !self.session.generic_mcp_apps_configured()
            && self.session.server_discovery().is_some()
            && !self.session.mcp_apps_active()
            && let Some(extensions) = &mut capabilities.extensions
        {
            extensions
                .remove(fastmcp_protocol::extensions::official_mcp_apps_extension_id().as_str());
        }
        let mut metadata = serde_json::to_value(FinalRequestMeta {
            protocol_version: MODERN_PROTOCOL_VERSION.to_owned(),
            client_capabilities: capabilities,
            client_info: Some(self.session.modern_client_implementation()),
            additional_metadata: BTreeMap::new(),
        })
        .map_err(|_| McpError::invalid_params("Memory client metadata is invalid"))?;
        let generated = metadata
            .as_object_mut()
            .expect("typed metadata is an object");
        if let Some(existing) = object.remove("_meta") {
            let existing = existing.as_object().ok_or_else(|| {
                McpError::invalid_params("Memory request metadata must be an object")
            })?;
            for (key, value) in existing {
                generated
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
        }
        if !generated.contains_key(crate::FINAL_LOG_LEVEL_META_KEY) {
            crate::insert_final_request_log_level(generated, self.log_level)?;
        }
        crate::trace::apply_metadata(generated, self.session.outbound_trace_context.as_ref());
        object.insert("_meta".to_owned(), metadata);
        Ok(parameters)
    }

    async fn flush_controls(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
    ) -> McpResult<()> {
        let mut io = self.io_turn(cx);
        let executor = io.executor;
        while executor.has_external_controls(cx)? {
            if io.sender.is_stdio() {
                io.sender
                    .flush_control(
                        io.receiver,
                        executor,
                        io.subscriptions,
                        cx,
                        cancellation,
                        deadline,
                        io.drive_batch,
                    )
                    .await?;
                continue;
            }
            let (permit, _) = reserve_capacity(&mut io, cancellation, deadline).await?;
            if let Err(error) = executor.commit_external_control(|message| permit.send(message)) {
                // A successfully reserved slot's control is fixed/validated.
                // The only remaining memory commit failure is disconnection.
                return Err(fail_connection(executor, io.subscriptions, error));
            }
        }
        // A failed connection also empties the queues, without delivery.
        executor.terminal_error().map_or(Ok(()), Err)
    }

    async fn flush_staged(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
    ) -> McpResult<()> {
        self.flush_staged_checked(
            cx,
            cancellation,
            deadline,
            &mut || Ok(()),
            Submission::Direct,
        )
        .await
    }

    async fn flush_staged_checked<F>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        before_send: &mut F,
        publication: Submission<&io::PublicationObservation>,
    ) -> McpResult<()>
    where
        F: FnMut() -> McpResult<()>,
    {
        let io = self.io_turn(cx);
        io.sender
            .flush_staged(
                io.receiver,
                io.executor,
                io.subscriptions,
                cx,
                cancellation,
                deadline,
                before_send,
                publication,
                io.drive_batch,
            )
            .await
    }

    async fn drive_once(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> McpResult<()> {
        let io = self.io_turn(cx);
        io.drive_batch.before_turn().await;
        let executor = io.executor;
        if executor.has_external_controls(cx)? {
            if io.sender.is_stdio() {
                return io
                    .sender
                    .drive_control_turn(
                        io.receiver,
                        executor,
                        io.subscriptions,
                        cx,
                        cancellation,
                        Instant::now() + SEND_ADMISSION_TIMEOUT,
                        io.drive_batch,
                    )
                    .await
                    .map(|_| ());
            }
            let mut sending = pin!(io.sender.reserve_send_async(cx));
            let mut receiving = pin!(io.receiver.recv_with_source_async(cx));
            let mut progress = pin!(poll_fn(|task| {
                if let Poll::Ready(result) = sending.as_mut().poll(task) {
                    return Poll::Ready(Ok(result));
                }
                receiving.as_mut().poll(task).map(Err)
            }));
            match wait_turn(
                cx,
                cancellation,
                TurnSource::Transport(executor),
                None,
                progress.as_mut(),
            )
            .await?
            {
                Some(Ok(Ok(permit))) => {
                    if let Err(error) =
                        executor.commit_external_control(|message| permit.send(message))
                    {
                        return Err(fail_connection(executor, io.subscriptions, error));
                    }
                }
                Some(Ok(Err(TransportError::Cancelled)) | Err(Err(TransportError::Cancelled))) => {
                    return Err(McpError::request_cancelled());
                }
                Some(Ok(Err(error)) | Err(Err(error))) => {
                    return Err(fail_transport(executor, io.subscriptions, error));
                }
                Some(Err(Ok(frame))) => {
                    admit_frame(executor, io.subscriptions, cx, frame)?;
                }
                None => {}
            }
        } else {
            let source = io.sender.receive_source(executor, io.drive_batch);
            let mut receiving = pin!(io.receiver.recv_with_source_async(cx));
            let mut progress = pin!(poll_fn(|task| {
                if let Poll::Ready(frame) = receiving.as_mut().poll(task) {
                    return Poll::Ready(Ok(Some(frame)));
                }
                match executor.has_external_controls(cx) {
                    Ok(true) => Poll::Ready(Ok(None)),
                    Ok(false) => Poll::Pending,
                    Err(error) => Poll::Ready(Err(error)),
                }
            }));
            match wait_turn(cx, cancellation, source, None, progress.as_mut()).await? {
                Some(Ok(Some(Ok(frame)))) => {
                    admit_frame(executor, io.subscriptions, cx, frame)?;
                }
                Some(Ok(Some(Err(TransportError::Cancelled)))) => {
                    return Err(McpError::request_cancelled());
                }
                Some(Ok(Some(Err(error)))) => {
                    return Err(fail_transport(executor, io.subscriptions, error));
                }
                Some(Err(error)) => return Err(error),
                Some(Ok(None)) | None => {}
            }
        }
        Ok(())
    }
}

impl Drop for MemoryClient {
    fn drop(&mut self) {
        if !self.closed {
            self.executor.fail_connection(McpError::request_cancelled());
        }
        self.subscriptions.discard_failed_events();
        // Dropping the two actual halves releases both channel directions.
        // Request handles retain only the bounded executor state, never I/O.
    }
}

fn checkpoint(cx: &Cx, cancellation: &McpRequestCancellation) -> McpResult<()> {
    if cancellation.is_cancel_requested()
        || cx
            .budget()
            .deadline
            .is_some_and(|deadline| cx.now() >= deadline)
        || cx.checkpoint().is_err()
    {
        return Err(McpError::request_cancelled());
    }
    Ok(())
}

fn fail_transport(
    executor: &MemoryExecutor,
    subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
    error: TransportError,
) -> McpError {
    fail_connection(executor, subscriptions, transport_error_to_mcp(error))
}

fn fail_connection(
    executor: &MemoryExecutor,
    subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
    error: McpError,
) -> McpError {
    executor.fail_connection(error.clone());
    subscriptions.discard_failed_events();
    error
}

fn admit_frame(
    executor: &MemoryExecutor,
    subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
    cx: &Cx,
    (frame, received_at): (ReceivedTransportFrame, Instant),
) -> McpResult<()> {
    let maintenance = executor.poll_timeouts_at(cx, received_at);
    // A timer/cancellation turn can retire an idle sibling. Release its data
    // before the newly arrived frame competes for the shared queue budget.
    subscriptions.discard_failed_events();
    maintenance?;
    // A well-formed frame can still fail the connection during routing.
    // Propagate that election before any driver can yield or publish again.
    let terminal = match subscriptions.route(executor, cx, &frame, received_at) {
        Ok(false) => {
            subscriptions.observe_unowned_catalog_frame(&frame);
            executor
                .drive_frame_observed(cx, frame, Some(received_at))
                .map_err(|error| fail_connection(executor, subscriptions, error))?
        }
        consumed => {
            executor.finish_subscription_frame();
            consumed?;
            executor.terminal_error()
        }
    };
    terminal.map_or(Ok(()), Err)
}

/// Capacity waits keep ingress live, including when both capacity-one queues
/// are full and the peer must finish sending before it can consume our write.
async fn reserve_capacity<'a>(
    io: &'a mut ClientIo<'_>,
    cancellation: &McpRequestCancellation,
    deadline: Instant,
) -> McpResult<(ClientSendPermit<'a>, &'a mut ClientReceiver)> {
    let cx = io.cx;
    let executor = io.executor;
    let receiver = &mut *io.receiver;
    let subscriptions = &mut *io.subscriptions;
    let mut sending = pin!(io.sender.reserve_send_async(cx));
    loop {
        io.drive_batch.before_turn().await;
        let maintenance = executor.poll_timeouts_at(cx, Instant::now());
        subscriptions.discard_failed_events();
        maintenance?;
        if let Some(error) = executor.terminal_error() {
            return Err(error);
        }
        // A previous read may already contain a reply for the next ID or a
        // reverse request that needs a control slot. Route it before granting
        // a fresh application permit. Never wait for another byte here.
        let buffered = receiver.has_buffered_stdio_frame();
        let turn = {
            let mut receiving = pin!(receiver.recv_with_source_async(cx));
            let mut progress = pin!(poll_fn(|task| {
                if !buffered && let Poll::Ready(result) = sending.as_mut().poll(task) {
                    return Poll::Ready(Ok(result));
                }
                receiving.as_mut().poll(task).map(Err)
            }));
            wait_turn(
                cx,
                cancellation,
                TurnSource::Transport(executor),
                Some(deadline),
                progress.as_mut(),
            )
            .await?
        };
        match turn {
            Some(Ok(Ok(permit))) => return Ok((permit, receiver)),
            Some(Ok(Err(TransportError::Cancelled)) | Err(Err(TransportError::Cancelled))) => {
                return Err(McpError::request_cancelled());
            }
            Some(Ok(Err(error)) | Err(Err(error))) => {
                return Err(fail_transport(executor, subscriptions, error));
            }
            Some(Err(Ok(frame))) => admit_frame(executor, subscriptions, cx, frame)?,
            None => {}
        }
    }
}

enum TurnSource<'a> {
    Transport(&'a MemoryExecutor),
    // A retained control has its own inner deadline. Only the outer turn
    // knows whether both halves suspended and can credit the driver batch.
    Stdio(&'a MemoryExecutor, &'a AtomicU64, Option<&'a DriveBatch>),
    Catalog(&'a crate::OperationWait),
}

/// Returns after one operation or a bounded maintenance tick. The operation
/// remains pinned by its caller across ticks, preserving channel waiter order.
/// Pass the executor for physical I/O. Higher-level waits must still poll
/// their request owner to collect an outcome elected before a later failure.
async fn wait_turn<F: Future>(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    source: TurnSource<'_>,
    deadline: Option<Instant>,
    mut operation: Pin<&mut F>,
) -> McpResult<Option<F::Output>> {
    let transport = match source {
        TurnSource::Transport(executor) | TurnSource::Stdio(executor, ..) => Some(executor),
        TurnSource::Catalog(_) => None,
    };
    let mut cancelled = pin!(cancellation.cancelled());
    let mut timer = None;
    let mut yielded_since = None;
    poll_fn(|task| {
        if let Err(error) = checkpoint(cx, cancellation) {
            return Poll::Ready(Err(error));
        }
        if cancelled.as_mut().poll(task).is_ready() {
            return Poll::Ready(Err(McpError::request_cancelled()));
        }
        // A detached owner can exhaust the control queue while this very
        // future is pending. A wake must not resume a retired reader or writer.
        if let Some(error) = transport.and_then(MemoryExecutor::terminal_error) {
            return Poll::Ready(Err(error));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Err(McpError::request_cancelled()));
        }
        // Ready is an atomic channel commitment. Never turn it into a local
        // cancellation after publication or after consuming an ingress frame.
        let (result, yielded) = match source {
            TurnSource::Transport(_) => (operation.as_mut().poll(task), false),
            TurnSource::Catalog(wait) => wait.poll(operation.as_mut(), task),
            TurnSource::Stdio(_, yields, _) => {
                let before = yields.load(Ordering::Relaxed);
                let result = operation.as_mut().poll(task);
                (result, before != yields.load(Ordering::Relaxed))
            }
        };
        if let Poll::Ready(result) = result {
            return Poll::Ready(Ok(Some(result)));
        }
        if cx.timer_driver().is_none()
            || !cx.capabilities().time
            || Cx::current().is_some_and(|ambient| !ambient.capabilities().time)
        {
            if !yielded {
                // An adapter can stop the waiter during its poll. No timer
                // is needed to observe a cancellation already in hand.
                checkpoint(cx, cancellation)?;
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return Poll::Ready(Err(McpError::request_cancelled()));
                }
                return Poll::Ready(Err(McpError::invalid_params(
                    "Pending memory client execution requires caller time capability and \
                     timer driver",
                )));
            }
            // A stream of blank lines can yield forever without completing a
            // frame. Give the owner its normal maintenance turn even here.
            if yielded_since.get_or_insert_with(Instant::now).elapsed() >= CHECKPOINT_INTERVAL {
                return Poll::Ready(Ok(None));
            }
        } else {
            let delay = deadline.map_or(CHECKPOINT_INTERVAL, |deadline| {
                CHECKPOINT_INTERVAL.min(deadline.saturating_duration_since(Instant::now()))
            });
            let delay = cx.budget().deadline.map_or(delay, |deadline| {
                delay.min(Duration::from_nanos(deadline.duration_since(cx.now())))
            });
            let _current = Cx::set_current(Some(cx.clone()));
            let timer = timer.get_or_insert_with(|| asupersync::time::sleep(cx.now(), delay));
            if Pin::new(timer).poll(task).is_ready() {
                return Poll::Ready(Ok(None));
            }
        }
        if yielded && let TurnSource::Stdio(_, _, Some(batch)) = source {
            batch.yields.fetch_add(1, Ordering::Relaxed);
        }
        Poll::Pending
    })
    .await
}

fn decode_response(
    request: &CoreRequest,
    response: JsonRpcResponse,
    source: Option<&str>,
    allow_tasks: bool,
) -> McpResult<(CoreResult, Option<FinalCacheTtlDiagnostic>)> {
    let result = response_result(response)?;
    if !allow_tasks && result.get("resultType").and_then(Value::as_str) == Some("task") {
        return Err(McpError::invalid_request(
            "Memory Task result requires an explicitly admitted Tasks tool call",
        ));
    }
    decode_core_result_with_cache_ttl_from_source(request, &result, source)
}

fn response_result(response: JsonRpcResponse) -> McpResult<Value> {
    if let Some(error) = response.error {
        let code = error
            .code
            .as_i32()
            .map(McpErrorCode::from)
            .unwrap_or(McpErrorCode::InternalError);
        return Err(match error.data {
            Some(data) => McpError::with_data(code, error.message, data),
            None => McpError::new(code, error.message),
        });
    }
    response
        .result
        .ok_or_else(|| McpError::invalid_request("Memory response omitted its result"))
}

#[cfg(test)]
mod extension_tests;

#[cfg(test)]
mod native_stdio_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_protocol::ExactJsonValue;
    use fastmcp_transport::memory::create_memory_transport_pair_with_capacity;
    use serde_json::json;

    pub(super) fn run<F: Future<Output = ()>>(test: impl FnOnce(Cx) -> F) {
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            assert!(cx.blocking_pool_handle().is_none());
            asupersync::time::timeout(cx.now(), Duration::from_secs(5), test(cx))
                .await
                .expect("memory client must progress on its caller runtime");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    fn info() -> ClientInfo {
        ClientInfo {
            name: "typed-memory-client".to_owned(),
            version: "1".to_owned(),
        }
    }

    fn discovery() -> Value {
        json!({"resultType":"complete", "supportedVersions":["2026-07-28"],
            "capabilities":{}, "ttlMs":0, "cacheScope":"private"})
    }

    pub(super) fn tools() -> Value {
        json!({"resultType":"complete", "tools":[], "ttlMs":0, "cacheScope":"private"})
    }

    fn complete() -> Value {
        json!({"resultType":"complete", "content":[]})
    }

    pub(super) fn response(id: i64, result: Value) -> JsonRpcMessage {
        JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), result))
    }

    pub(super) async fn receive(
        cx: &Cx,
        peer: &mut MemoryTransport,
        method: &str,
        id: Option<i64>,
    ) -> JsonRpcRequest {
        let JsonRpcMessage::Request(request) = peer.recv_async(cx).await.unwrap() else {
            panic!("expected a client request");
        };
        assert_eq!(request.method, method);
        assert_eq!(request.id, id.map(RequestId::Number));
        request
    }

    async fn connected(cx: &Cx) -> (MemoryClient, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
        peer.send_async(cx, &response(1, discovery()))
            .await
            .unwrap();
        let client = MemoryClient::connect(cx, transport, info(), ClientCapabilities::default())
            .await
            .unwrap();
        let request = receive(cx, &mut peer, "server/discover", Some(1)).await;
        assert_eq!(
            request.params.unwrap()["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
            "typed-memory-client"
        );
        assert!(
            client
                .server_discovery()
                .supported_versions()
                .iter()
                .any(|version| version == "2026-07-28")
        );
        (client, peer)
    }

    pub(super) async fn bounded_client(
        cx: &Cx,
        builder: MemoryClientBuilder,
        discovery: Value,
        limit: usize,
    ) -> (MemoryClient, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
        peer.send_async(cx, &response(1, discovery)).await.unwrap();
        let client = builder
            .connect(cx, transport.with_max_message_size(limit))
            .await
            .unwrap();
        receive(cx, &mut peer, "server/discover", Some(1)).await;
        (client, peer)
    }

    // A full queue must never turn a local refusal into a capacity wait.
    pub(super) async fn assert_immediate_size_error<T>(send: impl Future<Output = McpResult<T>>) {
        let mut send = pin!(send);
        let Poll::Ready(Err(error)) = poll_fn(|task| Poll::Ready(send.as_mut().poll(task))).await
        else {
            panic!("oversized frame must fail on the first poll");
        };
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert_eq!(error.message, crate::TRANSPORT_CODEC_ERROR);
    }

    #[test]
    fn typed_memory_completion_preserves_context_result_and_caller_cancellation() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let wire = json!({
                "ref": {"type": "ref/prompt", "name": "deploy", "title": "Deploy"},
                "argument": {"name": "environment", "value": "sta"},
                "context": {"arguments": {"region": "west"}}
            });
            let params: crate::CompletionParams = serde_json::from_value(wire.clone()).unwrap();
            let cancelled = McpRequestCancellation::new();
            cancelled.cancel();
            assert_eq!(
                client
                    .complete(&cx, &cancelled, params.clone())
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );

            let live = McpRequestCancellation::new();
            let reply = serde_json::from_str(
                r#"{"resultType":"complete","completion":{"values":["staging"]},"com.example/exact":7.30e-2}"#,
            )
            .unwrap();
            peer.send_async(&cx, &response(2, reply)).await.unwrap();
            let result = client.complete(&cx, &live, params.clone()).await.unwrap();
            assert!(matches!(
                &result,
                CoreResult::Final(FinalCoreResult::Completion { .. })
            ));
            assert!(result.encode().unwrap().contains("7.30e-2"));
            let mut sent = receive(&cx, &mut peer, "completion/complete", Some(2))
                .await
                .params
                .unwrap();
            let meta = sent.as_object_mut().unwrap().remove("_meta").unwrap();
            assert_eq!(
                meta[fastmcp_protocol::FINAL_PROTOCOL_VERSION_META_KEY],
                MODERN_PROTOCOL_VERSION
            );
            assert_eq!(sent, wire);

            peer.send_async(
                &cx,
                &response(
                    3,
                    json!({
                        "resultType": "input_required",
                        "inputRequests": {"roots": {"method": "roots/list"}},
                    }),
                ),
            )
            .await
            .unwrap();
            assert!(client.complete(&cx, &live, params).await.is_err());
            receive(&cx, &mut peer, "completion/complete", Some(3)).await;
        });
    }

    async fn result(
        cx: &Cx,
        client: &mut MemoryClient,
        execution: &mut MemoryRequestExecution,
    ) -> CoreResult {
        loop {
            match client
                .next_event(cx, &McpRequestCancellation::new(), execution)
                .await
                .unwrap()
            {
                Some(MemoryRequestEvent::Result(result)) => return *result,
                Some(MemoryRequestEvent::Notification(_)) => {}
                None => panic!("execution lost its result"),
            }
        }
    }

    #[test]
    fn memory_log_floor_is_per_request_and_explicit_metadata_takes_precedence() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            for (id, parameters, expected) in [
                (2, json!({}), None),
                (3, json!({}), Some("warning")),
                (
                    4,
                    json!({"_meta":{"io.modelcontextprotocol/logLevel":"debug"}}),
                    Some("debug"),
                ),
                (5, json!({}), Some("warning")),
                (6, json!({}), None),
            ] {
                if id == 3 {
                    client
                        .set_log_level_typed(crate::LoggingLevel::Warning)
                        .unwrap();
                } else if id == 6 {
                    client.clear_log_level();
                }
                let mut execution = client
                    .execute_core(&cx, &live, "tools/list", parameters)
                    .await
                    .unwrap();
                let wire = receive(&cx, &mut peer, "tools/list", Some(id)).await;
                let parameters = wire.params.unwrap();
                assert_eq!(
                    parameters["_meta"].get(crate::FINAL_LOG_LEVEL_META_KEY),
                    expected.map(|level| json!(level)).as_ref(),
                );
                peer.send_async(&cx, &response(id, tools())).await.unwrap();
                result(&cx, &mut client, &mut execution).await;
            }
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn obs01_memory_wire_requires_policy_bounds_metadata_and_bypasses_cache() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let cancellation = McpRequestCancellation::new();
            let raw_trace = json!({"_meta": {
                "traceparent": crate::trace::TEST_TRACEPARENT,
                "tracestate": "untrusted=caller",
                "baggage": "authorization=caller-secret",
                "example.test/kept": "application-data"
            }});
            let mut execution = client
                .execute_core(&cx, &cancellation, "tools/list", raw_trace.clone())
                .await
                .unwrap();
            let wire = receive(&cx, &mut peer, "tools/list", Some(2)).await;
            let metadata = &wire.params.unwrap()["_meta"];
            for field in ["traceparent", "tracestate", "baggage"] {
                assert!(
                    metadata.get(field).is_none(),
                    "raw {field} is not authority"
                );
            }
            assert_eq!(metadata["example.test/kept"], "application-data");
            peer.send_async(&cx, &response(2, tools())).await.unwrap();
            result(&cx, &mut client, &mut execution).await;

            let decision = crate::trace::test_decision(
                fastmcp_core::TraceTransport::Memory,
                "owned-memory-peer",
            );
            client.set_outbound_trace_context(Some(decision)).unwrap();
            let mut execution = client
                .execute_core(&cx, &cancellation, "tools/list", raw_trace)
                .await
                .unwrap();
            let wire = receive(&cx, &mut peer, "tools/list", Some(3)).await;
            let metadata = &wire.params.unwrap()["_meta"];
            assert_eq!(metadata["traceparent"], crate::trace::TEST_TRACEPARENT);
            assert_eq!(metadata["tracestate"], "vendor=kept");
            assert_eq!(metadata["baggage"], "region=us");
            assert_eq!(metadata["example.test/kept"], "application-data");
            peer.send_async(&cx, &response(3, tools())).await.unwrap();
            result(&cx, &mut client, &mut execution).await;

            // Saturate the application carrier after the three required
            // request fields. The policy remains installed, but telemetry
            // must disappear instead of rejecting this valid request.
            let metadata = (0..fastmcp_protocol::common_types::MAX_METADATA_ENTRIES - 3)
                .map(|index| (format!("example.test/key{index}"), Value::Null))
                .collect::<serde_json::Map<_, _>>();
            let mut execution = client
                .execute_core(&cx, &cancellation, "tools/list", json!({"_meta": metadata}))
                .await
                .unwrap();
            let wire = receive(&cx, &mut peer, "tools/list", Some(4)).await;
            let parameters = wire.params.unwrap();
            let metadata = parameters["_meta"].as_object().unwrap();
            assert_eq!(
                metadata.len(),
                fastmcp_protocol::common_types::MAX_METADATA_ENTRIES
            );
            assert!(!metadata.contains_key("traceparent"));
            assert!(!metadata.contains_key("tracestate"));
            assert!(!metadata.contains_key("baggage"));
            peer.send_async(&cx, &response(4, tools())).await.unwrap();
            result(&cx, &mut client, &mut execution).await;

            client.set_final_result_cache_enabled(true);
            for id in [5, 6] {
                let mut cacheable = tools();
                cacheable["ttlMs"] = json!(60_000);
                peer.send_async(&cx, &response(id, cacheable))
                    .await
                    .unwrap();
                client.list_tools(&cx, &cancellation, None).await.unwrap();
                let wire = receive(&cx, &mut peer, "tools/list", Some(id)).await;
                assert_eq!(wire.params.unwrap()["_meta"]["baggage"], "region=us");
            }
            assert_eq!(client.final_result_cache_stats().fills, 0);
            assert_eq!(client.final_result_cache_stats().hits, 0);

            client.set_outbound_trace_context(None).unwrap();
            let mut cacheable = tools();
            cacheable["ttlMs"] = json!(60_000);
            peer.send_async(&cx, &response(7, cacheable)).await.unwrap();
            client.list_tools(&cx, &cancellation, None).await.unwrap();
            let wire = receive(&cx, &mut peer, "tools/list", Some(7)).await;
            assert!(wire.params.unwrap()["_meta"].get("traceparent").is_none());
            client.list_tools(&cx, &cancellation, None).await.unwrap();
            assert_eq!(client.final_result_cache_stats().fills, 1);
            assert_eq!(client.final_result_cache_stats().hits, 1);
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_operator_snapshot_uses_live_executor_and_retains_shutdown() {
        use fastmcp_core::{
            OperatorExecutorSnapshot, OperatorLifecycle, OperatorProfile, OperatorReadiness,
            OperatorReason, OperatorSnapshot,
        };

        run(|cx| async move {
            for peer_failure in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let initial = OperatorSnapshot::capture(&client).unwrap();
                let _: &OperatorExecutorSnapshot = &initial;
                assert_eq!(initial.profile(), OperatorProfile::Modern);
                assert_eq!(initial.lifecycle(), OperatorLifecycle::Running);
                assert_eq!(initial.readiness(), OperatorReadiness::Ready);
                assert_eq!(initial.requests().pending, 0);
                assert_eq!(initial.correlations().pending, 0);
                assert_eq!(initial.correlations().retained_terminals, 0);

                let cancellation = McpRequestCancellation::new();
                let mut first = client
                    .execute_core(&cx, &cancellation, "tools/list", json!({}))
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                peer.send_async(&cx, &response(2, tools())).await.unwrap();

                // The result is physically queued. Observation must leave it
                // unread and preserve the live request's admission charge.
                let queued = OperatorSnapshot::capture(&client).unwrap();
                assert_eq!(queued.requests().pending, 1);
                assert_eq!(queued.correlations().pending, 1);
                assert_eq!(queued.requests().deferred_controls, 0);
                assert!(matches!(
                    result(&cx, &mut client, &mut first).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
                let completed = OperatorSnapshot::capture(&client).unwrap();
                assert_eq!(completed.requests().pending, 0);
                assert_eq!(completed.correlations().pending, 0);
                assert_eq!(completed.correlations().retained_terminals, 0);
                assert_eq!(
                    completed.correlations().tombstones,
                    initial.correlations().tombstones + 1
                );

                let mut pending = client
                    .execute_core(&cx, &cancellation, "tools/list", json!({}))
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", Some(3)).await;
                assert_eq!(
                    OperatorSnapshot::capture(&client)
                        .unwrap()
                        .requests()
                        .pending,
                    1
                );
                if peer_failure {
                    peer.close(&cx).unwrap();
                    assert!(
                        client
                            .next_event(&cx, &cancellation, &mut pending)
                            .await
                            .is_err()
                    );
                }
                client.close(&cx).unwrap();
                if !peer_failure {
                    assert!(
                        client
                            .next_event(&cx, &cancellation, &mut pending)
                            .await
                            .is_err()
                    );
                }
                assert!(
                    client
                        .next_event(&cx, &cancellation, &mut pending)
                        .await
                        .unwrap()
                        .is_none()
                );

                let stopped = OperatorSnapshot::capture(&client).unwrap();
                assert_eq!(stopped.lifecycle(), OperatorLifecycle::Stopped);
                assert_eq!(stopped.readiness(), OperatorReadiness::NotReady);
                assert_eq!(stopped.requests().pending, 0);
                assert_eq!(
                    stopped.reasons()[0],
                    Some(if peer_failure {
                        OperatorReason::ExecutorFailed
                    } else {
                        OperatorReason::ExecutorStopped
                    })
                );
                assert_eq!(
                    stopped.configuration_generation(),
                    initial.configuration_generation()
                );
                assert_eq!(initial.readiness(), OperatorReadiness::Ready);
                assert!(
                    client
                        .execute_core(&cx, &cancellation, "tools/list", json!({}))
                        .await
                        .is_err()
                );
            }
        });
    }

    #[test]
    fn memory_client_correlates_reordered_results_and_exact_request_progress() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let mut server = cx
                .spawn(move |peer_cx| async move {
                    let call = receive(&peer_cx, &mut peer, "tools/call", Some(2)).await;
                    let params = call.params.unwrap();
                    assert_eq!(params["arguments"]["note"], "private-call");
                    assert_eq!(
                        params["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                        "typed-memory-client"
                    );
                    receive(&peer_cx, &mut peer, "tools/list", Some(3)).await;
                    peer.send_async(&peer_cx, &response(3, tools()))
                        .await
                        .unwrap();
                    for token in ["foreign", "owned"] {
                        peer.send_async(
                            &peer_cx,
                            &JsonRpcMessage::Request(JsonRpcRequest::notification(
                                "notifications/progress",
                                Some(json!({"progressToken":token,"progress":1})),
                            )),
                        )
                        .await
                        .unwrap();
                    }
                    let mut payload = complete();
                    for (name, exact) in [
                        ("x-number", "1.20e+4"),
                        ("x-zero", "-0"),
                        ("x-large", "123456789012345678901234567890"),
                    ] {
                        payload[name] = Value::Number(
                            exact
                                .parse::<serde_json::Number>()
                                .expect("valid JSON number"),
                        );
                    }
                    peer.send_async(&peer_cx, &response(2, payload))
                        .await
                        .unwrap();
                    peer
                })
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            let mut call = client
                .execute_core(
                    &cx,
                    &cancellation,
                    "tools/call",
                    json!({
                        "name":"echo", "arguments":{"note":"private-call"},
                        "_meta":{
                            "progressToken":"owned",
                            "io.modelcontextprotocol/clientInfo":{"name":"spoof","version":"9"}
                        }
                    }),
                )
                .await
                .unwrap();
            for rendered in [format!("{call:?}"), format!("{call:#?}")] {
                assert!(rendered.contains("request_id"));
                assert!(!rendered.contains("private-call"));
                assert!(!rendered.contains("owned"));
            }
            let mut list = client
                .execute_core(&cx, &cancellation, "tools/list", json!({}))
                .await
                .unwrap();
            let Some(MemoryRequestEvent::Notification(progress)) = client
                .next_event(&cx, &cancellation, &mut call)
                .await
                .unwrap()
            else {
                panic!("matching progress precedes its final result");
            };
            assert_eq!(progress.params.unwrap()["progressToken"], "owned");
            assert!(matches!(
                result(&cx, &mut client, &mut list).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            let CoreResult::Final(FinalCoreResult::ToolsCall {
                result: call_result,
                ..
            }) = result(&cx, &mut client, &mut call).await
            else {
                panic!("typed tool result");
            };
            for (name, exact) in [
                ("x-number", "1.20e+4"),
                ("x-zero", "-0"),
                ("x-large", "123456789012345678901234567890"),
            ] {
                assert_eq!(
                    call_result
                        .extras
                        .members()
                        .iter()
                        .find(|member| member.name == name)
                        .unwrap()
                        .value,
                    ExactJsonValue::Number(exact.to_owned())
                );
            }
            let unmatched = client.take_server_notifications();
            assert_eq!(unmatched.len(), 1);
            assert_eq!(
                unmatched[0].params.as_ref().unwrap()["progressToken"],
                "foreign"
            );
            assert!(
                client
                    .next_event(&cx, &cancellation, &mut call)
                    .await
                    .unwrap()
                    .is_none()
            );
            let _peer = server.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_observer_keeps_prequeued_logs_out_of_an_immediately_published_call() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let log = |data: &str| {
                JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/message",
                    Some(json!({"level":"info","data":data})),
                ))
            };
            peer.send_async(&cx, &log("earlier")).await.unwrap();
            let mut owner = client
                .execute_core(&cx, &token, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            assert!(client.take_server_notifications().is_empty());

            let mut observed = Vec::new();
            let mut record = |notice: JsonRpcRequest| observed.push(notice.params.unwrap());
            let mut waiting = Box::pin(client.next_event_with_server_notifications(
                &cx,
                &token,
                &mut owner,
                &mut record,
            ));
            // The one-slot input queue can accept the live log only once
            // the observer's first receive turn has admitted the earlier one.
            assert!(
                poll_fn(|task| Poll::Ready(waiting.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            peer.send_async(&cx, &log("current")).await.unwrap();
            assert!(
                poll_fn(|task| Poll::Ready(waiting.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            peer.send_async(&cx, &response(2, tools())).await.unwrap();
            assert!(matches!(
                waiting.await.unwrap(),
                Some(MemoryRequestEvent::Result(_))
            ));
            assert_eq!(observed, [json!({"level":"info","data":"current"})]);
            let retained = client.take_server_notifications();
            assert_eq!(retained.len(), 1);
            assert_eq!(retained[0].params.as_ref().unwrap()["data"], "earlier");
            assert!(client.take_server_notifications().is_empty());
        });
    }

    #[test]
    fn memory_observer_cancellation_precedes_buffered_progress() {
        run(|cx| async move {
            for stop in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut owner = client
                    .execute_core(
                        &cx,
                        &live,
                        "tools/call",
                        json!({"name":"work","arguments":{},"_meta":{"progressToken":"owned"}}),
                    )
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/call", Some(2)).await;
                for (method, params) in [
                    ("notifications/message", json!({"level":"info","data":"log"})),
                    (
                        "notifications/progress",
                        json!({"progressToken":"owned","progress":1}),
                    ),
                ] {
                    let notice = JsonRpcRequest::notification(method, Some(params));
                    peer.send_async(&cx, &JsonRpcMessage::Request(notice))
                        .await
                        .unwrap();
                    client.drive_once(&cx, &live).await.unwrap();
                }
                let waiter = McpRequestCancellation::new();
                let mut logs = Vec::new();
                let event = client
                    .next_event_with_server_notifications(&cx, &waiter, &mut owner, &mut |notice| {
                        logs.push(notice.params.unwrap()["data"].clone());
                        if stop {
                            waiter.cancel();
                        }
                    })
                    .await;
                assert_eq!(logs, [json!("log")]);
                if stop {
                    assert_eq!(event.unwrap_err().code, McpErrorCode::RequestCancelled);
                    client.flush_deferred_controls(&cx).await.unwrap();
                    let cancel = receive(&cx, &mut peer, "notifications/cancelled", None).await;
                    assert_eq!(cancel.params.unwrap()["requestId"], 2);
                } else {
                    assert!(matches!(
                        event.unwrap(),
                        Some(MemoryRequestEvent::Notification(notice))
                            if notice.params.as_ref().unwrap()["progress"] == 1
                    ));
                    peer.send_async(&cx, &response(2, complete())).await.unwrap();
                    assert!(matches!(
                        client.next_event(&cx, &live, &mut owner).await.unwrap(),
                        Some(MemoryRequestEvent::Result(_))
                    ));
                }
                let again = client.next_event(&cx, &live, &mut owner).await.unwrap();
                assert!(again.is_none());
                assert!(client.take_server_notifications().is_empty());
                assert!(!client.is_closed());
            }
        });
    }

    #[test]
    fn memory_client_drains_ingress_while_both_capacity_one_directions_are_full() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let cancellation = McpRequestCancellation::new();
            let mut first = client
                .execute_core(&cx, &cancellation, "tools/list", json!({}))
                .await
                .unwrap();
            // Client-to-peer now holds request 2; peer-to-client holds a log.
            peer.send_async(
                &cx,
                &JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/message",
                    Some(json!({"level":"info","data":"before read"})),
                )),
            )
            .await
            .unwrap();
            let mut server = cx
                .spawn(move |peer_cx| async move {
                    // Deliberately finish writing before reading another request.
                    // A send-only capacity waiter deadlocks this exact peer.
                    peer.send_async(&peer_cx, &response(2, tools()))
                        .await
                        .unwrap();
                    receive(&peer_cx, &mut peer, "tools/list", Some(2)).await;
                    receive(&peer_cx, &mut peer, "tools/list", Some(3)).await;
                    peer.send_async(&peer_cx, &response(3, tools()))
                        .await
                        .unwrap();
                    peer
                })
                .unwrap();
            let mut second = client
                .execute_core(&cx, &cancellation, "tools/list", json!({}))
                .await
                .unwrap();
            assert!(matches!(
                result(&cx, &mut client, &mut second).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert!(matches!(
                result(&cx, &mut client, &mut first).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert_eq!(client.take_server_notifications().len(), 1);
            let _peer = server.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_rejects_reverse_requests_after_real_capacity_without_losing_owners() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let mut first = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            let original = client.executor.pending_records();
            // The peer's opposite-direction ID has the same mathematical
            // value as our active ID, but its exact spelling must be echoed.
            let reverse_id = RequestId::Integer("2.00".to_owned());
            peer.send_async(
                &cx,
                &JsonRpcMessage::Request(JsonRpcRequest::new(
                    "roots/list",
                    Some(json!({})),
                    reverse_id.clone(),
                )),
            )
            .await
            .unwrap();
            {
                // The actual outbound slot still holds request 2. Dropping
                // this capacity-blocked wait must preserve the queued reply.
                let mut waiting = pin!(client.next_event(&cx, &live, &mut first));
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            assert_eq!(client.executor.pending_records(), original);
            assert!(client.executor.has_external_controls(&cx).unwrap());
            assert!(client.executor.terminal_error().is_none());
            assert_eq!(client.next_id, 3);
            assert!(client.take_cancellation_events().is_empty());

            let mut server = cx
                .spawn(move |peer_cx| async move {
                    receive(&peer_cx, &mut peer, "tools/list", Some(2)).await;
                    let JsonRpcMessage::Response(rejection) =
                        peer.recv_async(&peer_cx).await.unwrap()
                    else {
                        panic!("the reverse request receives an error response before new work");
                    };
                    assert_eq!(rejection.id, Some(reverse_id));
                    assert!(rejection.result.is_none());
                    assert_eq!(
                        rejection.error.as_ref().unwrap().code.as_i32(),
                        Some(-32601)
                    );
                    // A duplicate rejection or cancellation would fail this read.
                    receive(&peer_cx, &mut peer, "tools/list", Some(3)).await;
                    peer.send_async(&peer_cx, &response(3, tools()))
                        .await
                        .unwrap();
                    peer.send_async(&peer_cx, &response(2, tools()))
                        .await
                        .unwrap();
                    peer
                })
                .unwrap();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            assert_eq!(sibling.request_id(), &RequestId::Number(3));
            assert!(matches!(
                result(&cx, &mut client, &mut first).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert!(matches!(
                result(&cx, &mut client, &mut sibling).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert!(!client.executor.has_external_controls(&cx).unwrap());
            assert!(client.executor.terminal_error().is_none());
            assert!(client.take_cancellation_events().is_empty());
            let _peer = server.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    /// Poll once, require a suspension and drop the wait in that state.
    pub(super) async fn poll_pending(work: impl Future) {
        let mut work = pin!(work);
        poll_fn(|task| {
            assert!(work.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[test]
    fn memory_client_yields_between_ready_frames_during_capacity_and_result_waits() {
        use fastmcp_transport::memory::channel;

        run(|cx| async move {
            for wait_for_capacity in [false, true] {
                let (requests, incoming) = channel(1);
                let (replies, outgoing) = channel(81);
                let mut peer = MemoryTransport::from_channels(replies, incoming);
                peer.send_async(&cx, &response(1, discovery())).await.unwrap();
                let mut client = MemoryClient::connect(
                    &cx,
                    MemoryTransport::from_channels(requests, outgoing),
                    info(),
                    ClientCapabilities::default(),
                )
                .await
                .unwrap();
                receive(&cx, &mut peer, "server/discover", Some(1)).await;
                let live = McpRequestCancellation::new();
                let mut owner = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                // Keep the outbound slot full and the entire inbound burst
                // immediately readable, including the real result at its tail.
                for id in 100..180 {
                    peer.send_async(&cx, &response(id, json!({}))).await.unwrap();
                }
                peer.send_async(&cx, &response(2, tools())).await.unwrap();
                if wait_for_capacity {
                    poll_pending(client.execute_core(&cx, &live, "tools/list", json!({}))).await;
                } else {
                    poll_pending(client.next_event(&cx, &live, &mut owner)).await;
                }
                let mut seen = client.take_uncorrelated_responses();
                assert!((1..=64).contains(&seen.len()));
                assert_eq!(client.next_id, 3);
                assert!(client.take_cancellation_events().is_empty());
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                assert!(matches!(
                    result(&cx, &mut client, &mut owner).await,
                    CoreResult::Final(FinalCoreResult::ToolsList { .. })
                ));
                drop(owner);
                seen.extend(client.take_uncorrelated_responses());
                assert_eq!(seen.len(), 80);
                for (id, reply) in (100..180).zip(seen) {
                    assert_eq!(reply.id, Some(RequestId::Number(id)));
                }
                assert!(!client.has_pending_protocol_work());
            }
        });
    }

    #[test]
    fn memory_client_draining_uncorrelated_responses_releases_capacity() {
        use crate::execution::MAX_RETAINED_PEER_ACTIVITY;

        fn assert_full(batch: &[JsonRpcResponse]) {
            assert_eq!(batch.len(), MAX_RETAINED_PEER_ACTIVITY);
            for reply in batch {
                assert_eq!(reply.id, Some(RequestId::Number(777)));
            }
        }

        run(|cx| async move {
            for drain in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut owner = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                let pending = client.executor.pending_records();
                let foreign = response(777, json!({}));
                for _ in 0..MAX_RETAINED_PEER_ACTIVITY {
                    peer.send_async(&cx, &foreign).await.unwrap();
                    client.drive_once(&cx, &live).await.unwrap();
                }
                if drain {
                    assert_full(&client.take_uncorrelated_responses());
                    assert!(client.take_uncorrelated_responses().is_empty());
                }
                assert!(!client.is_closed());
                assert_eq!(client.executor.pending_records(), pending);

                peer.send_async(&cx, &response(778, json!({})))
                    .await
                    .unwrap();
                let admission = client.drive_once(&cx, &live).await;
                let retained = client.take_uncorrelated_responses();
                if drain {
                    admission.unwrap();
                    assert_eq!(retained.len(), 1);
                    assert_eq!(retained[0].id, Some(RequestId::Number(778)));
                    assert_eq!(client.executor.pending_records(), pending);
                    peer.send_async(&cx, &response(2, tools())).await.unwrap();
                    assert!(matches!(
                        result(&cx, &mut client, &mut owner).await,
                        CoreResult::Final(FinalCoreResult::ToolsList { .. })
                    ));
                    assert!(!client.is_closed());
                } else {
                    let failure = admission.unwrap_err();
                    assert_eq!(failure.code, McpErrorCode::InternalError);
                    assert_eq!(failure.message, "Client uncorrelated-response queue is full");
                    assert_full(&retained);
                    let error = client.next_event(&cx, &live, &mut owner).await.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InternalError);
                    assert_eq!(error.message, "Client uncorrelated-response queue is full");
                    assert!(client.is_closed());
                }
                assert!(
                    client
                        .next_event(&cx, &live, &mut owner)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(client.take_uncorrelated_responses().is_empty());
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_client_checks_reverse_reply_size_before_capacity() {
        async fn check_wait<T>(operation: impl Future<Output = McpResult<T>>, fits: bool) {
            if fits {
                let mut waiting = pin!(operation);
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
            } else {
                assert_immediate_size_error(operation).await;
            }
        }

        run(|cx| async move {
            // Keep discovery and the incoming request below both limits. The
            // peer's ID aliases our live ID but must be echoed byte for byte.
            let id = RequestId::Integer(format!("2.{}", "0".repeat(768)));
            let reverse = JsonRpcMessage::Request(JsonRpcRequest::new(
                "roots/list",
                Some(json!({})),
                id.clone(),
            ));
            let expected = serde_json::to_vec(&JsonRpcResponse::error(
                Some(id),
                McpError::method_not_found("roots/list").into(),
            ))
            .unwrap();
            assert!(serde_json::to_vec(&reverse).unwrap().len() < expected.len());

            for sending in [false, true] {
                for limit in [expected.len(), expected.len() - 1] {
                    let fits = limit == expected.len();
                    let builder = MemoryClient::builder(info());
                    let (mut client, mut peer) =
                        bounded_client(&cx, builder, discovery(), limit).await;
                    let live = McpRequestCancellation::new();
                    let mut first = client
                        .execute_core(&cx, &live, "tools/list", json!({}))
                        .await
                        .unwrap();
                    let original = client.executor.pending_records();
                    peer.send_async(&cx, &reverse).await.unwrap();

                    // Both drivers can consume the peer request while request
                    // 2 still occupies the only outbound slot.
                    if sending {
                        let sibling = client.execute_core(&cx, &live, "tools/list", json!({}));
                        Box::pin(check_wait(sibling, fits)).await;
                    } else {
                        Box::pin(check_wait(client.next_event(&cx, &live, &mut first), fits)).await;
                    }
                    assert_eq!(client.executor.has_external_controls(&cx).unwrap(), fits);
                    if fits {
                        assert_eq!(client.executor.pending_records(), original);
                    } else {
                        assert!(client.is_closed());
                        assert!(client.executor.pending_records().is_empty());
                        if sending {
                            let event = client.next_event(&cx, &live, &mut first);
                            assert_immediate_size_error(event).await;
                        }
                        let end = client.next_event(&cx, &live, &mut first).await.unwrap();
                        assert!(end.is_none());
                    }
                    assert_eq!(client.next_id, 3);
                    assert!(client.take_cancellation_events().is_empty());
                    receive(&cx, &mut peer, "tools/list", Some(2)).await;
                    if fits {
                        client.flush_deferred_controls(&cx).await.unwrap();
                        let reply = peer.recv_with_source_async(&cx).await.unwrap();
                        assert_eq!(reply.source(), expected.as_slice());
                        assert!(!client.executor.has_external_controls(&cx).unwrap());
                        peer.send_async(&cx, &response(2, tools())).await.unwrap();
                        assert!(matches!(
                            result(&cx, &mut client, &mut first).await,
                            CoreResult::Final(FinalCoreResult::ToolsList { .. })
                        ));
                    }
                    client.close(&cx).unwrap();
                    assert!(matches!(
                        peer.recv_async(&cx).await,
                        Err(TransportError::Closed)
                    ));
                }
            }
        });
    }

    #[test]
    fn memory_client_checks_exact_outbound_limit_before_capacity() {
        run(|cx| async move {
            const LIMIT: usize = 1024;
            let (mut client, mut peer) =
                bounded_client(&cx, MemoryClient::builder(info()), discovery(), LIMIT).await;
            let live = McpRequestCancellation::new();
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            let original = client.executor.pending_records();
            let params = |n| json!({"name":"echo","arguments":{"value":"x".repeat(n)}});
            let template = JsonRpcRequest::new(
                "tools/call",
                Some(client.parameters_with_tasks(params(0), false).unwrap()),
                3_i64,
            );
            let room = LIMIT - serde_json::to_vec(&template).unwrap().len();
            assert_immediate_size_error(client.execute_core(
                &cx,
                &live,
                "tools/call",
                params(room + 1),
            ))
            .await;
            assert_eq!(client.next_id, 3);
            assert_eq!(client.executor.pending_records(), original);
            assert!(!client.executor.has_external_controls(&cx).unwrap());

            let mut exact = {
                let mut sending = pin!(client.execute_core(&cx, &live, "tools/call", params(room)));
                let turn = poll_fn(|task| Poll::Ready(sending.as_mut().poll(task))).await;
                assert!(turn.is_pending());
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                sending.await.unwrap()
            };
            let frame = peer.recv_with_source_async(&cx).await.unwrap();
            assert_eq!(frame.source().len(), LIMIT);
            let wire: Value = serde_json::from_slice(frame.source()).unwrap();
            assert_eq!(wire["id"], 3);
            assert_eq!(wire["method"], "tools/call");
            assert_eq!(wire["params"]["arguments"]["value"], "x".repeat(room));
            peer.send_async(&cx, &response(2, tools())).await.unwrap();
            result(&cx, &mut client, &mut sibling).await;
            peer.send_async(&cx, &response(3, complete()))
                .await
                .unwrap();
            result(&cx, &mut client, &mut exact).await;
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_unsent_cancellation_drop_and_invalid_input_spend_no_ids() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let mut first = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            let original = client.executor.pending_records();
            for (method, parameters) in [
                ("initialize", json!({})),
                ("tools/list", json!({"_meta":[]})),
            ] {
                assert_eq!(
                    client
                        .execute_core(&cx, &live, method, parameters)
                        .await
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidParams
                );
                assert_eq!(client.next_id, 3);
                assert_eq!(client.executor.pending_records(), original);
            }
            for drop_wait in [false, true] {
                let cancellation = McpRequestCancellation::new();
                {
                    let mut sending =
                        pin!(client.execute_core(&cx, &cancellation, "tools/list", json!({})));
                    poll_fn(|task| {
                        assert!(sending.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    if !drop_wait {
                        cancellation.cancel();
                        assert_eq!(
                            sending.await.unwrap_err().code,
                            McpErrorCode::RequestCancelled
                        );
                    }
                }
                assert_eq!(client.next_id, 3);
                assert_eq!(client.executor.pending_records(), original);
                assert!(!client.executor.has_external_controls(&cx).unwrap());
            }
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            peer.send_async(&cx, &response(2, tools())).await.unwrap();
            assert!(matches!(
                result(&cx, &mut client, &mut first).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            let mut next = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(3)).await;
            peer.send_async(&cx, &response(3, tools())).await.unwrap();
            result(&cx, &mut client, &mut next).await;
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_dropped_and_original_token_cancelled_owners_do_not_poison_siblings() {
        run(|cx| async move {
            for mode in ["drop", "token", "explicit"] {
                let (mut client, mut peer) = connected(&cx).await;
                let first_token = McpRequestCancellation::new();
                let mut first = Some(
                    client
                        .execute_core(&cx, &first_token, "tools/list", json!({}))
                        .await
                        .unwrap(),
                );
                match mode {
                    "drop" => {
                        drop(first.take());
                    }
                    "token" => {
                        first_token.cancel();
                    }
                    _ => {
                        client.cancel(&cx, first.as_mut().unwrap()).unwrap();
                    }
                }
                // Attempting a new send must retain the unsent cancellation
                // control when the real outbound queue is still full.
                let live = McpRequestCancellation::new();
                {
                    let mut sending =
                        pin!(client.execute_core(&cx, &live, "tools/list", json!({})));
                    poll_fn(|task| {
                        assert!(sending.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                }
                assert_eq!(client.next_id, 3);
                assert!(client.executor.has_external_controls(&cx).unwrap());
                let mut server = cx
                    .spawn(move |peer_cx| async move {
                        receive(&peer_cx, &mut peer, "tools/list", Some(2)).await;
                        let cancel =
                            receive(&peer_cx, &mut peer, "notifications/cancelled", None).await;
                        assert_eq!(cancel.params.unwrap()["requestId"], 2);
                        receive(&peer_cx, &mut peer, "tools/list", Some(3)).await;
                        peer.send_async(&peer_cx, &response(2, tools()))
                            .await
                            .unwrap();
                        peer.send_async(&peer_cx, &response(3, tools()))
                            .await
                            .unwrap();
                        peer
                    })
                    .unwrap();
                let mut sibling = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                result(&cx, &mut client, &mut sibling).await;
                if let Some(first) = first.as_mut() {
                    // A new wait token cannot revive the old creating token.
                    assert_eq!(
                        client.next_event(&cx, &live, first).await.unwrap_err().code,
                        McpErrorCode::RequestCancelled
                    );
                }
                assert_eq!(client.take_cancellation_events().len(), 1);
                assert!(!client.executor.has_external_controls(&cx).unwrap());
                let _peer = server.join(&cx).await.unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_client_response_timeout_is_observable_without_peer_or_watchdog_wake() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let mut silent = client
                .execute_core_with_timeout_policy(
                    &cx,
                    &live,
                    "tools/list",
                    json!({}),
                    RequestTimeoutPolicy::new(
                        Duration::from_millis(40),
                        Duration::from_millis(100),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            let started = Instant::now();
            assert_eq!(
                client
                    .next_event(&cx, &live, &mut silent)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "outer watchdog cannot supply the missing wake"
            );
            assert!(!live.is_cancel_requested());
            assert_eq!(
                client.take_cancellation_events()[0].reason,
                crate::ExecutionTerminalReason::IdleTimeout
            );
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_original_token_cancels_while_an_already_committed_sibling_is_driven() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let original = McpRequestCancellation::new();
            let live = McpRequestCancellation::new();
            let mut first = client
                .execute_core(&cx, &original, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            let mut sibling = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(3)).await;
            original.cancel();
            let mut server = cx
                .spawn(move |peer_cx| async move {
                    // The late response races cancellation while a different
                    // handle, with a different token, owns the read operation.
                    peer.send_async(&peer_cx, &response(2, tools()))
                        .await
                        .unwrap();
                    peer.send_async(&peer_cx, &response(3, tools()))
                        .await
                        .unwrap();
                    let cancelled =
                        receive(&peer_cx, &mut peer, "notifications/cancelled", None).await;
                    assert_eq!(cancelled.params.unwrap()["requestId"], 2);
                    peer
                })
                .unwrap();
            result(&cx, &mut client, &mut sibling).await;
            assert_eq!(
                client
                    .next_event(&cx, &live, &mut first)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );
            assert!(!live.is_cancel_requested());
            let _peer = server.join(&cx).await.unwrap();
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_returns_input_required_and_only_sends_an_explicit_continuation() {
        run(|cx| async move {
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            peer.send_async(&cx, &response(1, discovery()))
                .await
                .unwrap();
            let capabilities: ClientCapabilities =
                serde_json::from_value(json!({"roots":{}})).unwrap();
            let mut client = MemoryClient::connect(&cx, transport, info(), capabilities)
                .await
                .unwrap();
            receive(&cx, &mut peer, "server/discover", Some(1)).await;
            let live = McpRequestCancellation::new();
            let mut call = client
                .execute_core(
                    &cx,
                    &live,
                    "tools/call",
                    json!({"name":"interactive","arguments":{}}),
                )
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            peer.send_async(&cx, &response(2, json!({"resultType":"input_required", "inputRequests":{"roots":{"method":"roots/list"}}, "requestState":"round-1"}))).await.unwrap();
            let CoreResult::Final(FinalCoreResult::ToolsCallInputRequired {
                result: required, ..
            }) = result(&cx, &mut client, &mut call).await
            else {
                panic!("caller receives the typed continuation branch");
            };
            assert_eq!(required.request_state(), Some("round-1"));
            assert_eq!(
                client.next_id, 3,
                "input-required does not cause an implicit retry"
            );
            assert!(client.executor.pending_records().is_empty());
            let mut continuation = client.execute_core(&cx, &live, "tools/call", json!({
                "name":"interactive", "arguments":{}, "requestState":"round-1", "inputResponses":{"roots":{"roots":[]}}
            })).await.unwrap();
            let retry = receive(&cx, &mut peer, "tools/call", Some(3)).await;
            assert_eq!(
                retry.params.unwrap()["inputResponses"],
                json!({"roots":{"roots":[]}})
            );
            peer.send_async(&cx, &response(3, complete()))
                .await
                .unwrap();
            assert!(matches!(
                result(&cx, &mut client, &mut continuation).await,
                CoreResult::Final(FinalCoreResult::ToolsCall { .. })
            ));
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_caller_deadline_interrupts_full_queue_before_publication() {
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            // The current-thread root is a registered obligation holder;
            // a request-only Cx cannot commit the setup messages.
            let healthy = Cx::current().unwrap();
            Box::pin(asupersync::time::timeout(
                healthy.now(),
                Duration::from_secs(3),
                async {
                    let (mut client, mut peer) = connected(&healthy).await;
                    let live = McpRequestCancellation::new();
                    let first = client
                        .execute_core(&healthy, &live, "tools/list", json!({}))
                        .await
                        .unwrap();
                    let before = client.executor.pending_records();
                    let limited = runtime.request_cx_with_budget(
                        asupersync::Budget::INFINITE
                            .with_deadline(healthy.now().saturating_add_nanos(40_000_000)),
                    );
                    let started = Instant::now();
                    assert_eq!(
                        client
                            .execute_core(&limited, &live, "tools/list", json!({}))
                            .await
                            .unwrap_err()
                            .code,
                        McpErrorCode::RequestCancelled
                    );
                    assert!(started.elapsed() < Duration::from_secs(1));
                    assert!(!live.is_cancel_requested());
                    assert_eq!(client.next_id, 3);
                    assert_eq!(client.executor.pending_records(), before);
                    receive(&healthy, &mut peer, "tools/list", Some(2)).await;
                    client.close(&healthy).unwrap();
                    drop(first);
                },
            ))
            .await
            .unwrap();
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    #[test]
    fn memory_client_bad_typed_result_and_foreign_handle_leave_healthy_owner_usable() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let (mut other, _other_peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let mut bad = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            assert_eq!(
                other
                    .next_event(&cx, &live, &mut bad)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidParams
            );
            assert_eq!(
                other.cancel(&cx, &mut bad).unwrap_err().code,
                McpErrorCode::InvalidParams
            );
            assert_eq!(client.executor.pending_records().len(), 1);
            peer.send_async(&cx, &response(2, json!({"resultType":"complete","tools":"wrong","ttlMs":0,"cacheScope":"private"}))).await.unwrap();
            assert_eq!(
                client
                    .next_event(&cx, &live, &mut bad)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );
            let mut good = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(3)).await;
            peer.send_async(&cx, &response(3, tools())).await.unwrap();
            result(&cx, &mut client, &mut good).await;
            client.close(&cx).unwrap();
            other.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_terminal_failure_disconnects_both_halves_without_explicit_close() {
        run(|cx| async move {
            for correlated in [true, false] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut owner = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                // A sibling has already populated the cache. A refusal of
                // request 2 alone leaves the sibling's page usable.
                let mut page = tools();
                page["ttlMs"] = json!(60_000);
                peer.send_async(&cx, &response(3, page)).await.unwrap();
                client.list_tools(&cx, &live, None).await.unwrap();
                receive(&cx, &mut peer, "tools/list", Some(3)).await;
                let retained = client.subscriptions.final_result_cache.retained_size();
                assert_eq!(retained.0, 1);
                assert!(retained.1 > 0);
                let reply = JsonRpcResponse::error(
                    correlated.then_some(RequestId::Number(2)),
                    McpError::invalid_request("request refused").into(),
                );
                peer.send_async(&cx, &JsonRpcMessage::Response(reply))
                    .await
                    .unwrap();
                let failure = client.next_event(&cx, &live, &mut owner).await.unwrap_err();
                assert_eq!(failure.code, McpErrorCode::InvalidRequest);
                assert_eq!(client.is_closed(), !correlated);
                assert!(!client.is_native_stdio());
                let cache = &client.subscriptions.final_result_cache;
                if correlated {
                    assert_eq!(failure.message, "request refused");
                    assert_eq!(cache.retained_size(), retained);
                    client.list_tools(&cx, &live, None).await.unwrap();
                    assert_eq!(client.final_result_cache_stats().hits, 1);
                    let mut next = client
                        .execute_core(&cx, &live, "tools/list", json!({}))
                        .await
                        .unwrap();
                    receive(&cx, &mut peer, "tools/list", Some(4)).await;
                    peer.send_async(&cx, &response(4, tools())).await.unwrap();
                    assert!(matches!(
                        result(&cx, &mut client, &mut next).await,
                        CoreResult::Final(FinalCoreResult::ToolsList { .. })
                    ));
                } else {
                    assert_eq!(failure.message, "Peer response omitted a request ID");
                    assert_eq!(cache.retained_size(), (0, 0));
                    let (mut requests, mut replies) = peer.into_split();
                    assert!(matches!(
                        replies.send_async(&cx, &response(2, tools())).await,
                        Err(TransportError::Closed)
                    ));
                    assert!(matches!(
                        requests.recv_async(&cx).await,
                        Err(TransportError::Closed)
                    ));
                }
                assert!(
                    client
                        .next_event(&cx, &live, &mut owner)
                        .await
                        .unwrap()
                        .is_none()
                );
                client.close(&cx).unwrap();
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_client_closed_peer_releases_all_handles_and_close_never_waits_for_capacity() {
        run(|cx| async move {
            for local_close in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut first = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                let mut second = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                let started = Instant::now();
                if local_close {
                    client.close(&cx).unwrap();
                    assert!(started.elapsed() < Duration::from_millis(100));
                } else {
                    peer.close(&cx).unwrap();
                }
                assert!(client.next_event(&cx, &live, &mut first).await.is_err());
                assert!(
                    client
                        .next_event(&cx, &live, &mut first)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(client.next_event(&cx, &live, &mut second).await.is_err());
                assert!(
                    client
                        .next_event(&cx, &live, &mut second)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(client.executor.pending_records().is_empty());
                let next = client.next_id;
                assert!(
                    client
                        .execute_core(&cx, &live, "tools/list", json!({}))
                        .await
                        .is_err()
                );
                assert_eq!(client.next_id, next);
            }
        });
    }

    #[test]
    fn memory_client_original_cancellation_wins_peer_loss_and_is_consumed_once() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let original = McpRequestCancellation::new();
            let live = McpRequestCancellation::new();
            let mut execution = client
                .execute_core(&cx, &original, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            {
                let mut waiting = pin!(client.next_event(&cx, &live, &mut execution));
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                // The live observer is already inside the read operation.
                // Connection failure must inspect the original owner's token,
                // then report its cancellation instead of the raw read error.
                original.cancel();
                peer.close(&cx).unwrap();
                assert_eq!(
                    waiting.await.unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
            }
            assert!(!live.is_cancel_requested());
            assert!(execution.inner.terminal_error().is_none());
            assert!(client.executor.terminal_error().is_some());
            assert!(client.executor.pending_records().is_empty());
            for _ in 0..2 {
                assert!(
                    client
                        .next_event(&cx, &live, &mut execution)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_current_waiter_cancellation_precedes_buffered_progress() {
        run(|cx| async move {
            for first_delivered in [false, true] {
                for terminal_before_wait in [false, true] {
                    for cause in ["live", "token", "caller", "deadline"] {
                        let (mut client, mut peer) = connected(&cx).await;
                        let original = McpRequestCancellation::new();
                        let live = McpRequestCancellation::new();
                        let observer = McpRequestCancellation::new();
                        let mut owner = client
                            .execute_core(
                                &cx,
                                &original,
                                "tools/list",
                                json!({"_meta":{"progressToken":"buffered"}}),
                            )
                            .await
                            .unwrap();
                        receive(&cx, &mut peer, "tools/list", Some(2)).await;
                        let mut sibling = client
                            .execute_core(&cx, &live, "tools/list", json!({}))
                            .await
                            .unwrap();
                        receive(&cx, &mut peer, "tools/list", Some(3)).await;
                        for progress in [1, 2] {
                            peer.send_async(
                                &cx,
                                &JsonRpcMessage::Request(JsonRpcRequest::notification(
                                    "notifications/progress",
                                    Some(json!({"progressToken":"buffered","progress":progress})),
                                )),
                            )
                            .await
                            .unwrap();
                            client.drive_once(&cx, &live).await.unwrap();
                        }
                        if first_delivered {
                            assert!(matches!(
                                client.next_event(&cx, &live, &mut owner).await.unwrap(),
                                Some(MemoryRequestEvent::Notification(event))
                                    if event.params.as_ref().unwrap()["progress"] == 1
                            ));
                        }
                        if terminal_before_wait {
                            peer.send_async(&cx, &response(2, tools())).await.unwrap();
                            client.drive_once(&cx, &live).await.unwrap();
                        }
                        let waiter = match cause {
                            "caller" => {
                                let stopped = Cx::for_testing();
                                stopped.set_cancel_requested(true);
                                stopped
                            }
                            "deadline" => Cx::for_testing_with_budget(
                                asupersync::Budget::new().with_deadline(asupersync::Time::ZERO),
                            ),
                            _ => cx.clone(),
                        };
                        if cause == "token" {
                            assert!(observer.cancel());
                        }
                        let event = client.next_event(&waiter, &observer, &mut owner).await;
                        if cause == "live" || terminal_before_wait {
                            let expected = if first_delivered { 2 } else { 1 };
                            assert!(matches!(
                                event.unwrap(),
                                Some(MemoryRequestEvent::Notification(event))
                                    if event.params.as_ref().unwrap()["progress"] == expected
                            ));
                            if !first_delivered {
                                // A single read must leave the second event charged.
                                assert!(matches!(
                                    owner.inner.pop_stream_notification(),
                                    Some(event) if event.params.as_ref().unwrap()["progress"] == 2
                                ));
                            }
                            if !terminal_before_wait {
                                peer.send_async(&cx, &response(2, tools())).await.unwrap();
                            }
                            assert!(matches!(
                                result(&cx, &mut client, &mut owner).await,
                                CoreResult::Final(FinalCoreResult::ToolsList { .. })
                            ));
                            assert!(client.take_cancellation_events().is_empty());
                        } else {
                            assert_eq!(
                                event.unwrap_err().code,
                                McpErrorCode::RequestCancelled,
                                "{cause}"
                            );
                            assert!(
                                client
                                    .next_event(&waiter, &observer, &mut owner)
                                    .await
                                    .unwrap()
                                    .is_none()
                            );
                            assert!(owner.inner.pop_stream_notification().is_none());
                            let events = client.take_cancellation_events();
                            assert_eq!(events.len(), 1);
                            assert_eq!(events[0].request_id, RequestId::Number(2));
                            assert_eq!(
                                events[0].reason,
                                crate::ExecutionTerminalReason::CallerCancelled
                            );
                            client.drive_once(&cx, &live).await.unwrap();
                            let control =
                                receive(&cx, &mut peer, "notifications/cancelled", None).await;
                            assert_eq!(control.params.unwrap()["requestId"], 2);
                        }
                        peer.send_async(&cx, &response(3, tools())).await.unwrap();
                        assert!(matches!(
                            result(&cx, &mut client, &mut sibling).await,
                            CoreResult::Final(FinalCoreResult::ToolsList { .. })
                        ));
                        assert!(!original.is_cancel_requested());
                        assert!(!live.is_cancel_requested());
                        assert!(cx.checkpoint().is_ok());
                        assert!(client.executor.terminal_error().is_none());
                        client.close(&cx).unwrap();
                    }
                }
            }
        });
    }

    pub(super) fn queue_rejections(cx: &Cx, client: &MemoryClient, count: usize) {
        let source = br#"{"jsonrpc":"2.0","id":99,"method":"roots/list","params":{}}"#;
        for _ in 0..count {
            client
                .executor
                .drive_frame(cx, ReceivedTransportFrame::admit(source.to_vec()).unwrap())
                .unwrap();
        }
        assert!(client.executor.terminal_error().is_none());
        assert!(client.executor.has_external_controls(cx).unwrap());
    }

    #[test]
    fn memory_client_control_overflow_retires_disabled_cache() {
        run(|cx| async move {
            for detached in [false, true] {
                for overflow in [false, true] {
                    let (mut client, mut peer) = connected(&cx).await;
                    let live = McpRequestCancellation::new();
                    let uri = "file:///private";
                    let resource = json!({
                        "resultType":"complete", "cacheScope":"private", "ttlMs":60_000,
                        "contents":[{"uri":uri, "text":"retained resource"}],
                    });
                    peer.send_async(&cx, &response(2, resource)).await.unwrap();
                    client.read_resource(&cx, &live, uri).await.unwrap();
                    receive(&cx, &mut peer, "resources/read", Some(2)).await;
                    client.set_final_result_cache_enabled(false);
                    let stats = client.final_result_cache_stats();
                    assert_eq!(stats.fills, 1);
                    let cache = &client.subscriptions.final_result_cache;
                    let retained = cache.retained_size();
                    assert_eq!(retained.0, 1);
                    assert!(retained.1 > 0);
                    let set = crate::FinalCacheResultSet::Resource(uri.to_owned());
                    let generation = cache.begin_fetch(&set);

                    let mut request = client
                        .execute_core(&cx, &live, "tools/list", json!({}))
                        .await
                        .unwrap();
                    receive(&cx, &mut peer, "tools/list", Some(3)).await;
                    // Only the last control slot distinguishes a recoverable
                    // cancellation from a terminal connection failure.
                    let limit = crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS;
                    queue_rejections(&cx, &client, if overflow { limit } else { limit - 1 });
                    let result = if detached {
                        drop(request);
                        assert_eq!(client.is_closed(), overflow);
                        client.set_log_level_typed(crate::LoggingLevel::Warning)
                    } else {
                        client.cancel(&cx, &mut request)
                    };
                    assert_eq!(client.is_closed(), overflow);
                    assert!(!client.final_result_cache_enabled());
                    assert_eq!(client.final_result_cache_stats(), stats);
                    let cache = &client.subscriptions.final_result_cache;
                    if overflow {
                        let error = result.unwrap_err();
                        assert_eq!(error.message, "Client cancellation control queue is full");
                        assert_eq!(cache.retained_size(), (0, 0));
                        let retired = cache.begin_fetch(&set);
                        assert_ne!(retired, generation);
                        let again = client.list_tools(&cx, &live, None).await.unwrap_err();
                        assert_eq!(again.message, error.message);
                        let cache = &client.subscriptions.final_result_cache;
                        assert_eq!(cache.begin_fetch(&set), retired);
                    } else {
                        result.unwrap();
                        assert_eq!(cache.retained_size(), retained);
                        assert_eq!(cache.begin_fetch(&set), generation);
                    }
                    client.close(&cx).unwrap();
                    let cache = &client.subscriptions.final_result_cache;
                    assert_eq!(cache.retained_size(), (0, 0));
                }
            }
        });
    }

    #[test]
    fn memory_client_rechecks_a_blocked_control_flush_on_detached_overflow() {
        run(|cx| async move {
            for queued in [1, crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let request = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                queue_rejections(&cx, &client, queued);
                // Request 2 occupies the only slot. Keep the same flush alive
                // while dropping its sibling and then granting capacity.
                let mut flushing = Box::pin(client.flush_deferred_controls(&cx));
                poll_fn(|task| {
                    assert!(flushing.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                drop(request);
                receive(&cx, &mut peer, "tools/list", Some(2)).await;
                if queued == 1 {
                    // Memory selects the highest priority control at commit.
                    poll_fn(|task| {
                        assert!(flushing.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    let notice = receive(&cx, &mut peer, "notifications/cancelled", None).await;
                    assert_eq!(notice.params.unwrap()["requestId"], 2);
                    flushing.await.unwrap();
                    assert!(matches!(
                        peer.recv_async(&cx).await.unwrap(),
                        JsonRpcMessage::Response(reply)
                            if reply.id == Some(RequestId::Number(99))
                                && reply.error.as_ref().unwrap().code.as_i32() == Some(-32601)
                    ));
                    assert!(!client.is_closed());
                } else {
                    let error = flushing.await.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InternalError);
                    assert_eq!(error.message, "Client cancellation control queue is full");
                    assert!(client.is_closed());
                    let (mut requests, mut replies) = peer.into_split();
                    assert!(matches!(
                        requests.recv_async(&cx).await,
                        Err(TransportError::Closed)
                    ));
                    assert!(matches!(
                        replies.send_async(&cx, &response(2, tools())).await,
                        Err(TransportError::Closed)
                    ));
                }
                assert!(!live.is_cancel_requested());
                assert!(!client.has_pending_protocol_work());
            }
        });
    }

    #[test]
    fn memory_client_control_saturation_preserves_and_consumes_elected_cancellation() {
        run(|cx| async move {
            for mode in ["original", "observer-before-wait", "observer-after-pending"] {
                let (mut client, _peer) = connected(&cx).await;
                let original = McpRequestCancellation::new();
                let observer = McpRequestCancellation::new();
                let mut execution = client
                    .execute_core(&cx, &original, "tools/list", json!({}))
                    .await
                    .unwrap();
                let source = serde_json::to_vec(&JsonRpcMessage::Request(JsonRpcRequest::new(
                    "roots/list",
                    Some(json!({})),
                    2,
                )))
                .unwrap();
                // Fill only the bounded external rejection allowance, leaving
                // the ordinary owner active and the actual send queue untouched.
                for _ in 0..crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS {
                    client
                        .executor
                        .drive_frame(&cx, ReceivedTransportFrame::admit(source.clone()).unwrap())
                        .unwrap();
                }
                assert!(client.executor.terminal_error().is_none());
                assert_eq!(client.executor.pending_records().len(), 1);
                let error = if mode == "observer-after-pending" {
                    let mut waiting = pin!(client.next_event(&cx, &observer, &mut execution));
                    poll_fn(|task| {
                        assert!(waiting.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    observer.cancel();
                    waiting.await.unwrap_err()
                } else {
                    if mode == "original" {
                        original.cancel();
                    } else {
                        observer.cancel();
                    }
                    client
                        .next_event(&cx, &observer, &mut execution)
                        .await
                        .unwrap_err()
                };
                // Each cancellation path elects the owner's outcome before
                // its additional control overflows the shared queue.
                assert_eq!(error.code, McpErrorCode::RequestCancelled, "{mode}");
                assert_eq!(original.is_cancel_requested(), mode == "original");
                assert!(client.executor.terminal_error().is_some());
                assert!(execution.inner.terminal_error().is_none());
                assert!(
                    client
                        .next_event(&cx, &observer, &mut execution)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(!client.executor.has_external_controls(&cx).unwrap());
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_client_retained_success_wins_sibling_cancellation_control_overflow() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let stopped = McpRequestCancellation::new();
            let mut completed = client
                .execute_core(&cx, &live, "tools/list", json!({}))
                .await
                .unwrap();
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            let mut sibling = client
                .execute_core(&cx, &stopped, "tools/list", json!({}))
                .await
                .unwrap();
            // Model a successful response already routed while a sibling
            // drove ingress, but not yet consumed by its selected owner.
            let completed_source = serde_json::to_vec(&response(2, tools())).unwrap();
            client
                .executor
                .drive_frame(
                    &cx,
                    ReceivedTransportFrame::admit(completed_source).unwrap(),
                )
                .unwrap();
            let rejection_source = serde_json::to_vec(&JsonRpcMessage::Request(
                JsonRpcRequest::new("roots/list", Some(json!({})), 2),
            ))
            .unwrap();
            for _ in 0..crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS {
                client
                    .executor
                    .drive_frame(
                        &cx,
                        ReceivedTransportFrame::admit(rejection_source.clone()).unwrap(),
                    )
                    .unwrap();
            }
            stopped.cancel();
            assert!(matches!(
                result(&cx, &mut client, &mut completed).await,
                CoreResult::Final(FinalCoreResult::ToolsList { .. })
            ));
            assert!(
                client
                    .next_event(&cx, &live, &mut completed)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(client.executor.terminal_error().is_some());
            assert_eq!(
                client
                    .next_event(&cx, &live, &mut sibling)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );
            assert!(
                client
                    .next_event(&cx, &live, &mut sibling)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(client.executor.pending_records().is_empty());
            assert!(!client.executor.has_external_controls(&cx).unwrap());
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_client_discovery_rejects_legacy_without_sending_initialize() {
        run(|cx| async move {
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let mut peer_discovery = discovery();
            peer_discovery["supportedVersions"] = json!(["2024-11-05"]);
            peer.send_async(&cx, &response(1, peer_discovery))
                .await
                .unwrap();
            assert!(
                MemoryClient::connect(&cx, transport, info(), ClientCapabilities::default())
                    .await
                    .is_err()
            );
            receive(&cx, &mut peer, "server/discover", Some(1)).await;
            assert!(matches!(
                peer.recv_async(&cx).await,
                Err(TransportError::Closed)
            ));
        });
    }
}
