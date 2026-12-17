//! Native selected-era WebSocket requests for a composed proxy.
//!
//! The connection has one receive owner. Prepared requests only clone its
//! async mutex; they acquire it on the caller's runtime after the proxy route
//! mutex has been released. No reader task, private runtime, or synchronous
//! transport adapter is introduced here.

#[cfg(feature = "tasks")]
mod tasks;
#[cfg(test)]
mod tests;
#[cfg(feature = "tasks")]
pub use tasks::{PreparedProxyWebSocketTaskListener, PreparedProxyWebSocketTaskRequest};

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::Poll;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite};
use asupersync::sync::{LockError, Mutex, OwnedMutexGuard};
use fastmcp_client::{StdioSubscriptionEvent, WebSocketCatalogSubscriptionOwner, WebSocketClient};
use fastmcp_core::{McpContext, McpError, McpErrorCode, McpRequestCancellation, McpResult};
use fastmcp_protocol::common_types::{ExactNonNegativeJsonNumber, Implementation};
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::{
    ClientCapabilities, Content, CoreRequest, CoreResult, FINAL_LOG_LEVEL_META_KEY,
    FinalProgressNotificationParams, FinalRequestMeta, JsonRpcError, Prompt, PromptMessage,
    Resource, ResourceContent, ResourceTemplate, ServerDiscoverResult, SubscriptionFilter, Tool,
};

use super::{
    ProgressCallback, ProxyAsyncRequest, ProxyBackend, ProxyCatalogListener,
    ProxyCatalogListenerEvent, ProxyNativeCatalogCleanup, ProxyPollTimer,
    await_proxy_request_or_cancellation, catalog_capability, discovery_supports_final_capability,
    discovery_supports_final_completion, inbound_client_capabilities,
    inbound_identity_implementation, inbound_logging_level, relay_upstream_log_message,
};
use crate::handler::BoxFuture;

/// A selected-era WebSocket upstream owned by a proxy route.
///
/// Construct this from an already negotiated [`WebSocketClient`], or use
/// [`super::ProxyClient::from_websocket`]. Catalogs and requests execute through
/// the proxy's asynchronous APIs and retain the negotiated protocol models,
/// including final open result members and `input_required` outcomes. An
/// exact-2024 connection retains its initialize capabilities and its already
/// configured sampling/roots callbacks; it never acquires modern metadata.
///
/// Clones share one connection and serialize its receive turns with a
/// cancellation-aware mutex. Modern request identity, capabilities, logging,
/// and progress metadata come from the current [`McpContext`]. Exact-2024
/// identity and capabilities remain frozen by initialize, and its logging
/// controls execute under the same receive lock as the request. Modern catalog
/// and resource subscriptions share bounded receive turns; dropping their owner
/// retires only that listen before the connection's next operation. This
/// adapter relays Tasks only when the upstream admits the full official
/// extension and the gateway configures a positive Task retention ceiling.
pub struct ProxyWebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    client: Arc<Mutex<WebSocketClient<IO>>>,
    stop: McpRequestCancellation,
    peer: WebSocketPeer,
    client_implementation: Implementation,
    client_capabilities: ClientCapabilities,
    instructions: Option<String>,
    legacy_resource_updates: Arc<StdMutex<BTreeSet<String>>>,
}

#[derive(Clone)]
enum WebSocketPeer {
    Modern(Arc<ServerDiscoverResult>),
    Legacy {
        capabilities: fastmcp_protocol::ServerCapabilities,
    },
}

impl WebSocketPeer {
    const fn era(&self) -> ProtocolEra {
        match self {
            Self::Modern(_) => ProtocolEra::Modern2026,
            Self::Legacy { .. } => ProtocolEra::Legacy2024,
        }
    }

    fn implementation(&self) -> Option<&Implementation> {
        match self {
            Self::Modern(discovery) => discovery.implementation(),
            Self::Legacy { .. } => None,
        }
    }
}

impl<IO> Clone for ProxyWebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn clone(&self) -> Self {
        Self {
            client: Arc::clone(&self.client),
            stop: self.stop.clone(),
            peer: self.peer.clone(),
            client_implementation: self.client_implementation.clone(),
            client_capabilities: self.client_capabilities.clone(),
            instructions: self.instructions.clone(),
            legacy_resource_updates: Arc::clone(&self.legacy_resource_updates),
        }
    }
}

impl<IO> std::fmt::Debug for ProxyWebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyWebSocketClient")
            .field("era", &self.peer.era())
            .field("implementation", &self.peer.implementation())
            .finish_non_exhaustive()
    }
}

impl<IO> ProxyWebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Takes ownership of a successfully negotiated connection.
    ///
    /// Closed and occupied connections are rejected. Finish any
    /// earlier request or subscription before transferring its ownership. The
    /// retained discover/initialize snapshot determines catalog and completion
    /// availability. Exact-2024 resource subscriptions and logging controls
    /// are available only through asynchronous request execution; modern Tasks
    /// and catalog listeners remain gated to the modern era.
    pub fn new(client: WebSocketClient<IO>) -> McpResult<Self> {
        if client.is_closed() {
            return Err(McpError::invalid_request(
                "Proxy WebSocket upstream connection is closed",
            ));
        }
        if client.has_pending_protocol_work() {
            return Err(McpError::invalid_request(
                "Proxy WebSocket upstream still owns a request, subscription, or cleanup",
            ));
        }
        let session = client.session();
        let peer = match client.selected_protocol_era() {
            ProtocolEra::Modern2026 => WebSocketPeer::Modern(Arc::new(
                session.server_discovery().cloned().ok_or_else(|| {
                    McpError::invalid_request(
                        "Proxy WebSocket upstream has no modern discovery snapshot",
                    )
                })?,
            )),
            ProtocolEra::Legacy2024 => WebSocketPeer::Legacy {
                capabilities: session.server_capabilities().clone(),
            },
        };
        let client_implementation = session.modern_client_implementation();
        let mut client_capabilities = session.client_capabilities().clone();
        // This adapter owns core requests and catalog subscriptions. A locally
        // configured extension must not implicitly activate another relay.
        client_capabilities.extensions = None;
        let instructions = session.instructions().map(str::to_owned);
        Ok(Self {
            client: Arc::new(Mutex::new(client)),
            stop: McpRequestCancellation::new(),
            peer,
            client_implementation,
            client_capabilities,
            instructions,
            legacy_resource_updates: Arc::new(StdMutex::new(BTreeSet::new())),
        })
    }

    fn modern_discovery(&self) -> McpResult<&ServerDiscoverResult> {
        match &self.peer {
            WebSocketPeer::Modern(discovery) => Ok(discovery),
            WebSocketPeer::Legacy { .. } => Err(McpError::invalid_request(
                "Proxy WebSocket operation requires MCP 2026-07-28",
            )),
        }
    }

    fn retain_legacy_resource_updates(&self, client: &mut WebSocketClient<IO>) -> McpResult<()> {
        self.retain_legacy_resource_notifications(client.take_legacy_notifications())
    }

    fn retain_legacy_resource_notifications(
        &self,
        notifications: impl IntoIterator<Item = fastmcp_protocol::JsonRpcRequest>,
    ) -> McpResult<()> {
        // Frames queued by a prior ordinary request need the same admission
        // as fresh idle ingress. Validate before acquiring the update mutex.
        let mut admitted = Vec::new();
        for notification in notifications {
            if notification.method != "notifications/resources/updated" {
                continue;
            }
            if notification.jsonrpc != fastmcp_protocol::JSONRPC_VERSION
                || notification.id.is_some()
                || fastmcp_protocol::methods::validate_legacy_2024_11_05_method_params(
                    &notification.method,
                    notification.params.as_ref(),
                )
                .is_err()
            {
                return Err(McpError::invalid_request(
                    "Proxy WebSocket exact-2024 resource update is not admitted",
                ));
            }
            let uri = super::resource_updated_uri_from_legacy_notification(&notification)
                .ok_or_else(|| {
                    McpError::invalid_request("Proxy WebSocket resource update has no URI")
                })?;
            admitted.push(uri);
        }
        let mut updates = self.legacy_resource_updates.lock().map_err(|_| {
            McpError::internal_error("Proxy WebSocket resource update lock is unavailable")
        })?;
        for uri in admitted {
            if updates.len() >= fastmcp_client::MAX_QUEUED_FINAL_SERVER_NOTIFICATIONS
                && !updates.contains(&uri)
            {
                return Err(McpError::invalid_request(
                    "Proxy WebSocket resource update queue is full",
                ));
            }
            updates.insert(uri);
        }
        Ok(())
    }

    /// Stops admission on every clone and closes the shared upstream connection.
    ///
    /// Keep a clone before installing this backend when explicit connection
    /// shutdown is needed. Active requests and listeners are signalled before
    /// waiting for their receive custody; their native cancellation cleanup
    /// remains owned until completion. Keep driving those futures while close
    /// waits. Cancelling or dropping this wait does not reopen admission; a
    /// later close finishes teardown and retains any native cleanup failure.
    pub async fn close(&self, cx: &Cx) -> McpResult<()> {
        self.stop.cancel();
        let mut client = OwnedMutexGuard::lock(Arc::clone(&self.client), cx)
            .await
            .map_err(websocket_lock_error)?;
        client.close(cx).await
    }

    fn ensure_open(&self) -> McpResult<()> {
        if self.stop.is_cancel_requested() {
            return Err(McpError::invalid_request(
                "Proxy WebSocket upstream connection is closing or closed",
            ));
        }
        Ok(())
    }

    async fn lock_open_client(
        &self,
        ctx: &McpContext,
    ) -> McpResult<OwnedMutexGuard<WebSocketClient<IO>>> {
        Box::pin(async move {
            self.ensure_open()?;
            let client = await_native_admission(ctx, &self.stop, async {
                OwnedMutexGuard::lock(Arc::clone(&self.client), ctx.cx())
                    .await
                    .map_err(websocket_lock_error)
            })
            .await?;
            self.ensure_open()?;
            ctx.ensure_capability_live()?;
            Ok(client)
        })
        .await
    }
}

/// Sealed native ownership proof for cancellation-aware WebSocket execution.
///
/// The proxy may await this owner's bounded native cancellation cleanup
/// instead of dropping its future when cancellation wins. Its private field
/// prevents custom backends from opting arbitrary work into that exception.
#[doc(hidden)]
pub struct PreparedProxyWebSocketRequest {
    execution: Box<dyn ProxyAsyncRequest>,
}

impl PreparedProxyWebSocketRequest {
    pub(super) fn into_execution(self) -> Box<dyn ProxyAsyncRequest> {
        self.execution
    }
}

/// Sealed receive owner prepared without retaining the proxy route mutex.
#[doc(hidden)]
#[cfg(feature = "legacy-2024-11-05")]
pub struct PreparedProxyWebSocketLegacyPoll {
    receive: Box<dyn WebSocketLegacyNotificationPoll>,
}

#[cfg(feature = "legacy-2024-11-05")]
impl PreparedProxyWebSocketLegacyPoll {
    pub(super) async fn poll(self, ctx: &McpContext) -> McpResult<()> {
        self.receive.poll(ctx).await
    }
}

#[cfg(feature = "legacy-2024-11-05")]
trait WebSocketLegacyNotificationPoll: Send {
    fn poll(self: Box<Self>, ctx: &McpContext) -> BoxFuture<'_, McpResult<()>>;
}

#[cfg(feature = "legacy-2024-11-05")]
struct WebSocketLegacyPoll<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    backend: ProxyWebSocketClient<IO>,
}

#[cfg(feature = "legacy-2024-11-05")]
impl<IO> WebSocketLegacyNotificationPoll for WebSocketLegacyPoll<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll(self: Box<Self>, ctx: &McpContext) -> BoxFuture<'_, McpResult<()>> {
        Box::pin(async move {
            ctx.ensure_live()?;
            let mut client = self.backend.lock_open_client(ctx).await?;
            ctx.ensure_live()?;
            self.backend.retain_legacy_resource_updates(&mut client)?;
            let pending = !self
                .backend
                .legacy_resource_updates
                .lock()
                .map_err(|_| {
                    McpError::internal_error("Proxy WebSocket resource update lock is unavailable")
                })?
                .is_empty();
            if pending {
                return Ok(());
            }
            // The native turn retains partial ingress and owns any bounded
            // reverse-response cleanup before releasing the connection lock.
            let cancellation = McpRequestCancellation::new();
            let notification = drive_native_request(
                ctx,
                &cancellation,
                &self.backend.stop,
                client.poll_legacy_notification(ctx.cx(), Some(&cancellation)),
            )
            .await?;
            self.backend
                .retain_legacy_resource_notifications(notification)?;
            ctx.ensure_live()?;
            Ok(())
        })
    }
}

/// Sealed opening for a request-owned native WebSocket catalog listener.
#[doc(hidden)]
pub struct PreparedProxyWebSocketCatalogListener {
    opening: Box<dyn WebSocketCatalogOpening>,
}

impl PreparedProxyWebSocketCatalogListener {
    pub(super) async fn open(self, ctx: &McpContext) -> McpResult<Box<dyn ProxyCatalogListener>> {
        self.opening.open(ctx).await
    }
}

trait WebSocketCatalogOpening: Send {
    fn open(
        self: Box<Self>,
        ctx: &McpContext,
    ) -> BoxFuture<'_, McpResult<Box<dyn ProxyCatalogListener>>>;
}

struct WebSocketCatalogRequest<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    backend: ProxyWebSocketClient<IO>,
    notifications: SubscriptionFilter,
}

impl<IO> WebSocketCatalogOpening for WebSocketCatalogRequest<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn open(
        self: Box<Self>,
        ctx: &McpContext,
    ) -> BoxFuture<'_, McpResult<Box<dyn ProxyCatalogListener>>> {
        Box::pin(async move {
            let Self {
                backend,
                notifications,
            } = *self;
            ctx.ensure_live()?;
            let metadata = backend.request_metadata(ctx)?;
            let backend_client = Arc::clone(&backend.client);
            let mut client = backend.lock_open_client(ctx).await?;
            ctx.ensure_live()?;
            // A dropped send retains the native client's uncertainty guard;
            // after commitment the returned owner marks this exact listen for
            // retirement if cancellation wins before its acknowledgement.
            let owner = Box::pin(await_native_admission(ctx, &backend.stop, async {
                client
                    .open_owned_subscriptions_listener(ctx.cx(), notifications, metadata)
                    .await
            }))
            .await?;
            drop(client);
            ctx.ensure_live()?;
            backend.ensure_open()?;
            Ok(Box::new(WebSocketCatalogListener {
                client: backend_client,
                stop: backend.stop.clone(),
                owner,
                context: ctx.clone(),
            }) as Box<dyn ProxyCatalogListener>)
        })
    }
}

struct WebSocketCatalogListener<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    client: Arc<Mutex<WebSocketClient<IO>>>,
    stop: McpRequestCancellation,
    owner: WebSocketCatalogSubscriptionOwner,
    context: McpContext,
}

enum WebSocketSubscriptionTurn<IO, Event>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    Event(Event),
    Client(OwnedMutexGuard<WebSocketClient<IO>>),
}

/// A core request keeps exclusive ingress and identifier-free log custody,
/// but can route independently owned subscription events while it waits. Poll
/// that exact owner's queue alongside mutex acquisition; its registered wake
/// also observes settled cleanup after the outer cancellation timer stops.
async fn next_subscription_turn<IO, Event>(
    connection: &Arc<Mutex<WebSocketClient<IO>>>,
    cx: &Cx,
    wire_cancellation: &McpRequestCancellation,
    mut poll_owned_event: impl FnMut(&mut std::task::Context<'_>) -> Poll<McpResult<Event>>,
) -> McpResult<WebSocketSubscriptionTurn<IO, Event>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut acquiring = Some(Box::pin(OwnedMutexGuard::lock(Arc::clone(connection), cx)));
    // A cancelled caller cannot park on the ordinary mutex future. After
    // electing this owner's retirement, a capability-free context may only
    // acquire cleanup custody. It is never passed to ingress, expiry checks,
    // request admission, or I/O; those retain the original caller and token.
    let cleanup_cx = Cx::<asupersync::cx::cap::None>::detached_cancel_context();
    let mut cleanup_acquiring =
        Box::pin(OwnedMutexGuard::lock(Arc::clone(connection), &cleanup_cx));
    std::future::poll_fn(|task_cx| {
        loop {
            if let Poll::Ready(event) = poll_owned_event(task_cx) {
                return Poll::Ready(event.map(WebSocketSubscriptionTurn::Event));
            }
            let acquired = if let Some(acquiring) = acquiring.as_mut() {
                acquiring.as_mut().poll(task_cx)
            } else {
                cleanup_acquiring.as_mut().poll(task_cx)
            };
            match acquired {
                Poll::Ready(Ok(client)) => {
                    // A previous receive owner can publish a terminal immediately
                    // before releasing custody. Never let an old owner fall
                    // through to the replacement listener in the native slot.
                    if let Poll::Ready(event) = poll_owned_event(task_cx) {
                        return Poll::Ready(event.map(WebSocketSubscriptionTurn::Event));
                    }
                    return Poll::Ready(Ok(WebSocketSubscriptionTurn::Client(client)));
                }
                Poll::Ready(Err(LockError::Cancelled)) if acquiring.is_some() => {
                    wire_cancellation.cancel();
                    acquiring = None;
                    // Re-probe the original owner to elect retirement before the
                    // capability-free mutex wait is polled for the first time.
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(websocket_lock_error(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

impl<IO> ProxyCatalogListener for WebSocketCatalogListener<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn native_cleanup(&self) -> Option<ProxyNativeCatalogCleanup> {
        Some(ProxyNativeCatalogCleanup { _private: () })
    }

    fn next_async<'a>(
        &'a mut self,
        cx: &'a Cx,
        request_cancellation: &'a McpRequestCancellation,
    ) -> BoxFuture<'a, McpResult<ProxyCatalogListenerEvent>> {
        Box::pin(async move {
            let context = self.context.clone().with_request_cx(cx.clone());
            let wire_cancellation = McpRequestCancellation::new();
            drive_native_listener(
                &context,
                &wire_cancellation,
                request_cancellation,
                &self.stop,
                async {
                    loop {
                        let turn = next_subscription_turn(
                            &self.client,
                            cx,
                            &wire_cancellation,
                            |task_cx| self.owner.poll_next_event(cx, &wire_cancellation, task_cx),
                        )
                        .await?;
                        // Only the native receive is time-sliced. A selected timeout
                        // or cancellation retains its bounded control-write cleanup;
                        // dropping that write just to yield the mutex is not safe.
                        let event = match turn {
                            WebSocketSubscriptionTurn::Event(event) => Some(event),
                            WebSocketSubscriptionTurn::Client(mut client) => {
                                client
                                    .poll_subscription_event(cx, &wire_cancellation)
                                    .await?
                            }
                        };
                        if let Some(event) = event {
                            return Ok(match event {
                                StdioSubscriptionEvent::Acknowledged(filter) => {
                                    ProxyCatalogListenerEvent::Acknowledged(filter)
                                }
                                StdioSubscriptionEvent::Notification(notification) => {
                                    ProxyCatalogListenerEvent::Notification(notification)
                                }
                                StdioSubscriptionEvent::Terminal => {
                                    ProxyCatalogListenerEvent::Terminal
                                }
                            });
                        }
                        // Let queued ordinary requests acquire the sole receive owner
                        // before the listener begins another bounded ingress turn.
                        asupersync::runtime::yield_now().await;
                    }
                },
                |result| matches!(result, Ok(ProxyCatalogListenerEvent::Terminal)),
            )
            .await
        })
    }
}

struct WebSocketCoreRequest<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    backend: ProxyWebSocketClient<IO>,
    allow_tasks: bool,
}

impl<IO> ProxyAsyncRequest for WebSocketCoreRequest<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn client_implementation(&self) -> Implementation {
        self.backend.client_implementation.clone()
    }

    fn client_capabilities(&self) -> ClientCapabilities {
        self.backend.client_capabilities.clone()
    }

    fn execute<'a>(
        self: Box<Self>,
        ctx: &'a McpContext,
        request: CoreRequest,
        on_progress: &'a mut (dyn FnMut(FinalProgressNotificationParams) + Send),
    ) -> BoxFuture<'a, McpResult<CoreResult>> {
        Box::pin(async move {
            ctx.checkpoint()?;
            let (request, parameters) =
                self.backend
                    .prepare_parameters(ctx, request, self.allow_tasks)?;

            // A waiter owns no wire state yet, so cancellation may drop this
            // acquisition immediately. Once acquired, the native client owns
            // bounded retirement and cancellation-frame cleanup through the
            // end of its request future.
            let mut client = self.backend.lock_open_client(ctx).await?;
            ctx.checkpoint()?;

            // Notifications retained before this request belong to an earlier
            // owner and must never be replayed into this caller's context.
            let _ = client.take_final_server_notifications();
            let _ = client.take_final_progress_notifications();
            self.backend.retain_legacy_resource_updates(&mut client)?;
            let cancellation = McpRequestCancellation::new();
            let mut forward_log = |message| relay_upstream_log_message(ctx, &message);
            let legacy = self.backend.peer.era() == ProtocolEra::Legacy2024;
            if legacy
                && matches!(&self.backend.peer, WebSocketPeer::Legacy { capabilities }
                    if capabilities.logging.is_some())
                && request.method() != "logging/setLevel"
                && let Some(level) = inbound_logging_level(ctx)
            {
                // Exact-2024 logging is connection state. Set the current
                // caller's floor while holding the sole receive owner so a
                // sibling request cannot interleave another policy change.
                let response = drive_native_request(
                    ctx,
                    &cancellation,
                    &self.backend.stop,
                    client.request_with_raw_result_and_progress_and_logs(
                        ctx.cx(),
                        "logging/setLevel",
                        Some(serde_json::json!({"level": level})),
                        &cancellation,
                        &mut |_| {},
                        &mut |_| {},
                    ),
                )
                .await?;
                if let Some(error) = response.response.error.as_ref() {
                    return Err(websocket_upstream_rpc_error("logging/setLevel", error));
                }
                self.backend.retain_legacy_resource_updates(&mut client)?;
            }
            let mut progress_error = None;
            let mut forward_progress = |progress| {
                if legacy {
                    if progress_error.is_none() {
                        progress_error = forward_legacy_progress(ctx, progress).err();
                    }
                } else {
                    on_progress(progress);
                }
            };
            let outcome = drive_native_request_with_priority(
                ctx,
                &cancellation,
                &self.backend.stop,
                client.request_with_raw_result_and_progress_and_logs(
                    ctx.cx(),
                    request.method(),
                    parameters,
                    &cancellation,
                    &mut forward_progress,
                    &mut forward_log,
                ),
                |outcome| {
                    self.allow_tasks
                        && outcome.as_ref().is_ok_and(|response| {
                            response.response.error.is_none()
                                && response.response.result.as_ref().is_some_and(|result| {
                                    result.get("resultType").and_then(serde_json::Value::as_str)
                                        == Some("task")
                                })
                        })
                },
                None,
            )
            .await;
            // Live callbacks consume matching progress and requested logs as
            // they are admitted. Native listener events use their separate
            // owned queue, so discarding these unowned notifications cannot
            // steal a catalog or resource update from its downstream request.
            let _ = client.take_final_server_notifications();
            let _ = client.take_final_progress_notifications();
            let notifications = self.backend.retain_legacy_resource_updates(&mut client);
            drop(client);

            // Preserve native cancellation cleanup failures before consulting
            // the caller's cancellation again. A lost cancellation write must
            // not be disguised as an ordinary cancelled request.
            let response = outcome?;
            notifications?;
            if let Some(error) = progress_error {
                return Err(error);
            }
            if let Some(error) = response.response.error.as_ref() {
                return Err(websocket_upstream_rpc_error(request.method(), error));
            }
            let source = response.raw_result.as_deref().ok_or_else(|| {
                McpError::invalid_request(
                    "Proxy WebSocket upstream omitted its exact result source",
                )
            })?;
            request
                .decode_response_result(&response.response, source)
                .map_err(|error| {
                    McpError::invalid_request(format!(
                        "Proxy WebSocket upstream returned an invalid {} result: {error}",
                        request.method()
                    ))
                })
        })
    }
}

impl<IO> ProxyWebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn request_metadata(&self, ctx: &McpContext) -> McpResult<FinalRequestMeta> {
        self.ensure_open()?;
        let mut capabilities =
            inbound_client_capabilities(ctx).unwrap_or_else(|| self.client_capabilities.clone());
        capabilities.extensions = None;
        let mut metadata = FinalRequestMeta::new(capabilities);
        metadata.client_info = Some(
            inbound_identity_implementation(ctx)
                .unwrap_or_else(|| self.client_implementation.clone()),
        );
        if let Some(marker) = ctx.progress_marker() {
            metadata
                .additional_metadata
                .insert("progressToken".to_owned(), marker.clone());
        }
        if let Some(level) = inbound_logging_level(ctx) {
            metadata.additional_metadata.insert(
                FINAL_LOG_LEVEL_META_KEY.to_owned(),
                serde_json::to_value(level).map_err(McpError::from)?,
            );
        }
        Ok(metadata)
    }

    fn prepare_parameters(
        &self,
        ctx: &McpContext,
        request: CoreRequest,
        allow_tasks: bool,
    ) -> McpResult<(CoreRequest, Option<serde_json::Value>)> {
        self.ensure_open()?;
        if request.era() != self.peer.era() {
            return Err(McpError::invalid_request(
                "Proxy WebSocket request contradicts the selected protocol era",
            ));
        }
        let method = request.method();
        let core_method = matches!(
            method,
            "tools/list"
                | "resources/list"
                | "resources/templates/list"
                | "prompts/list"
                | "tools/call"
                | "resources/read"
                | "prompts/get"
                | "completion/complete"
        );
        let legacy_control = self.peer.era() == ProtocolEra::Legacy2024
            && matches!(
                method,
                "resources/subscribe" | "resources/unsubscribe" | "logging/setLevel" | "ping"
            );
        if !core_method && !legacy_control {
            return Err(McpError::invalid_request(
                "Proxy WebSocket upstream does not implement this core method",
            ));
        }
        let mut parameters = request.encode_params().map_err(|error| {
            McpError::invalid_params(format!("Proxy WebSocket parameters are invalid: {error}"))
        })?;
        if self.peer.era() == ProtocolEra::Legacy2024 {
            if allow_tasks {
                return Err(McpError::invalid_request(
                    "Proxy WebSocket Tasks require MCP 2026-07-28",
                ));
            }
            // Exact-2024 typed catalog/control models do not retain _meta.
            // Restore only the downstream progress marker after validating the
            // selected-era request, never the modern reserved metadata set.
            if let Some(marker) = ctx.progress_marker() {
                let value = parameters.get_or_insert_with(|| serde_json::json!({}));
                super::overlay_legacy_progress_token(value, marker)?;
            }
            return Ok((request, parameters));
        }
        let object = parameters
            .as_mut()
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| {
                McpError::invalid_params("Proxy WebSocket request parameters must be an object")
            })?;

        let metadata = self.request_metadata(ctx)?;
        #[cfg(feature = "tasks")]
        let metadata = if allow_tasks {
            self.task_request_metadata(ctx)?
        } else {
            metadata
        };
        #[cfg(not(feature = "tasks"))]
        let _ = allow_tasks;
        object.insert(
            "_meta".to_owned(),
            serde_json::to_value(metadata).map_err(McpError::from)?,
        );
        let request = CoreRequest::decode(ProtocolEra::Modern2026, method, parameters.as_ref())
            .map_err(|error| {
                McpError::invalid_params(format!(
                    "Proxy WebSocket request metadata is invalid: {error}"
                ))
            })?;
        Ok((request, parameters))
    }
}

impl<IO> ProxyBackend for ProxyWebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn async_protocol_era(&self) -> Option<ProtocolEra> {
        Some(self.peer.era())
    }

    fn supports_catalog_method(&self, method: &str) -> McpResult<bool> {
        match &self.peer {
            WebSocketPeer::Modern(discovery) => {
                discovery_supports_final_capability(discovery, catalog_capability(method)?)
            }
            WebSocketPeer::Legacy { capabilities } => {
                super::legacy_supports_catalog(capabilities, method)
            }
        }
    }

    fn prepare_native_websocket_request(
        &mut self,
    ) -> McpResult<Option<PreparedProxyWebSocketRequest>> {
        self.ensure_open()?;
        Ok(Some(PreparedProxyWebSocketRequest {
            execution: Box::new(WebSocketCoreRequest {
                backend: self.clone(),
                allow_tasks: false,
            }),
        }))
    }

    #[cfg(feature = "legacy-2024-11-05")]
    fn prepare_native_websocket_legacy_poll(
        &mut self,
    ) -> McpResult<Option<PreparedProxyWebSocketLegacyPoll>> {
        self.ensure_open()?;
        if self.peer.era() != ProtocolEra::Legacy2024 {
            return Err(McpError::invalid_request(
                "Proxy idle legacy receive requires an MCP 2024-11-05 WebSocket upstream",
            ));
        }
        Ok(Some(PreparedProxyWebSocketLegacyPoll {
            receive: Box::new(WebSocketLegacyPoll {
                backend: self.clone(),
            }),
        }))
    }

    #[cfg(feature = "tasks")]
    fn prepare_native_websocket_tasks_core_request(
        &mut self,
    ) -> McpResult<Option<PreparedProxyWebSocketRequest>> {
        self.ensure_open()?;
        super::discovery_admits_final_tasks_relay(self.modern_discovery()?)?;
        Ok(Some(PreparedProxyWebSocketRequest {
            execution: Box::new(WebSocketCoreRequest {
                backend: self.clone(),
                allow_tasks: true,
            }),
        }))
    }

    #[cfg(feature = "tasks")]
    fn supports_final_tasks_relay(&mut self) -> McpResult<bool> {
        Ok(self
            .modern_discovery()
            .is_ok_and(|discovery| super::discovery_admits_final_tasks_relay(discovery).is_ok()))
    }

    #[cfg(feature = "tasks")]
    fn start_final_task_request(
        &mut self,
        operation: super::ProxyFinalTaskOperation,
    ) -> McpResult<Option<super::ProxyFinalTaskRequest>> {
        self.ensure_open()?;
        super::discovery_admits_final_tasks_relay(self.modern_discovery()?)?;
        Ok(Some(super::ProxyFinalTaskRequest {
            kind: super::ProxyFinalTaskRequestKind::WebSocket(
                PreparedProxyWebSocketTaskRequest::new(self.clone(), operation),
            ),
        }))
    }

    #[cfg(feature = "tasks")]
    fn start_final_task_listener(
        &mut self,
        notifications: SubscriptionFilter,
    ) -> McpResult<Option<super::ProxyFinalTaskListenerRequest>> {
        self.ensure_open()?;
        super::discovery_admits_final_tasks_relay(self.modern_discovery()?)?;
        Ok(Some(super::ProxyFinalTaskListenerRequest {
            kind: super::ProxyFinalTaskListenerRequestKind::WebSocket(
                PreparedProxyWebSocketTaskListener::new(self.clone(), notifications),
            ),
        }))
    }

    fn supports_catalog_listener(&mut self) -> McpResult<bool> {
        Ok(self.peer.era() == ProtocolEra::Modern2026)
    }

    fn prepare_native_websocket_catalog_listener(
        &mut self,
        notifications: SubscriptionFilter,
    ) -> McpResult<Option<PreparedProxyWebSocketCatalogListener>> {
        self.ensure_open()?;
        self.modern_discovery()?;
        Ok(Some(PreparedProxyWebSocketCatalogListener {
            opening: Box::new(WebSocketCatalogRequest {
                backend: self.clone(),
                notifications,
            }),
        }))
    }

    fn supports_completion(&mut self) -> McpResult<bool> {
        match &self.peer {
            WebSocketPeer::Modern(discovery) => discovery_supports_final_completion(discovery),
            WebSocketPeer::Legacy { capabilities } => Ok(capabilities.completions.is_some()),
        }
    }

    fn upstream_instructions(&self) -> McpResult<Option<String>> {
        Ok(self.instructions.clone())
    }

    fn upstream_implementation(&self) -> McpResult<Option<Implementation>> {
        Ok(self.peer.implementation().cloned())
    }

    fn subscribe_resource(&mut self, _uri: &str) -> McpResult<()> {
        Err(websocket_requires_async())
    }

    fn unsubscribe_resource(&mut self, _uri: &str) -> McpResult<()> {
        Err(websocket_requires_async())
    }

    fn set_log_level(&mut self, _level: fastmcp_client::LoggingLevel) -> McpResult<()> {
        Err(websocket_requires_async())
    }

    fn take_legacy_peer_notifications(&mut self) -> McpResult<super::ProxyLegacyPeerNotifications> {
        let mut updates = self.legacy_resource_updates.lock().map_err(|_| {
            McpError::internal_error("Proxy WebSocket resource update lock is unavailable")
        })?;
        Ok(super::ProxyLegacyPeerNotifications {
            updated_uris: std::mem::take(&mut *updates).into_iter().collect(),
            ..super::ProxyLegacyPeerNotifications::default()
        })
    }

    fn list_tools(&mut self) -> McpResult<Vec<Tool>> {
        Err(websocket_requires_async())
    }

    fn list_resources(&mut self) -> McpResult<Vec<Resource>> {
        Err(websocket_requires_async())
    }

    fn list_resource_templates(&mut self) -> McpResult<Vec<ResourceTemplate>> {
        Err(websocket_requires_async())
    }

    fn list_prompts(&mut self) -> McpResult<Vec<Prompt>> {
        Err(websocket_requires_async())
    }

    fn call_tool(&mut self, _name: &str, _arguments: serde_json::Value) -> McpResult<Vec<Content>> {
        Err(websocket_requires_async())
    }

    fn call_tool_with_progress(
        &mut self,
        _name: &str,
        _arguments: serde_json::Value,
        _on_progress: ProgressCallback<'_>,
    ) -> McpResult<Vec<Content>> {
        Err(websocket_requires_async())
    }

    fn read_resource(&mut self, _uri: &str) -> McpResult<Vec<ResourceContent>> {
        Err(websocket_requires_async())
    }

    fn get_prompt(
        &mut self,
        _name: &str,
        _arguments: HashMap<String, String>,
    ) -> McpResult<Vec<PromptMessage>> {
        Err(websocket_requires_async())
    }
}

fn websocket_requires_async() -> McpError {
    McpError::invalid_request(
        "Native WebSocket proxy requests require the asynchronous ProxyClient APIs",
    )
}

fn forward_legacy_progress(
    ctx: &McpContext,
    progress: FinalProgressNotificationParams,
) -> McpResult<()> {
    if ctx.is_final_request_surface() {
        return super::forward_final_progress_to_context(ctx, progress);
    }
    // The native request already admitted this exact marker and monotonically
    // increasing progress. Legacy notification senders use their finite-f64
    // callback; their exact-final callback intentionally emits nothing. Admit
    // that projection only when its JSON encoding retains the exact value.
    let finite = |value: &ExactNonNegativeJsonNumber| {
        let projected = value
            .as_str()
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .ok_or_else(|| McpError::invalid_request("Legacy proxy progress is not finite"))?;
        let encoded = serde_json::Number::from_f64(projected)
            .and_then(|number| ExactNonNegativeJsonNumber::try_from_number(number).ok())
            .ok_or_else(|| McpError::invalid_request("Legacy proxy progress is not finite"))?;
        if &encoded != value {
            return Err(McpError::invalid_request(
                "Legacy proxy progress cannot be represented without rounding",
            ));
        }
        Ok(projected)
    };
    let value = finite(&progress.progress)?;
    if let Some(total) = progress.total.as_ref() {
        ctx.report_progress_with_total(value, finite(total)?, progress.message.as_deref());
    } else {
        ctx.report_progress(value, progress.message.as_deref());
    }
    Ok(())
}

fn websocket_lock_error(error: LockError) -> McpError {
    match error {
        LockError::Cancelled => McpError::request_cancelled(),
        LockError::TimedOut(_) => {
            McpError::internal_error("Timed out acquiring the proxy WebSocket connection")
        }
        LockError::Poisoned | LockError::PolledAfterCompletion => {
            McpError::internal_error("Proxy WebSocket connection lock is unavailable")
        }
    }
}

/// Only mutex acquisition and native guarded listen sends may be dropped at
/// this boundary. An interrupted send records writer uncertainty before the
/// guard releases custody; close then retires that writer without flushing it.
async fn await_native_admission<T>(
    ctx: &McpContext,
    connection_stop: &McpRequestCancellation,
    operation: impl Future<Output = McpResult<T>>,
) -> McpResult<T> {
    await_proxy_request_or_cancellation(ctx, async {
        let mut operation = std::pin::pin!(operation);
        let mut stopped = std::pin::pin!(connection_stop.cancelled());
        std::future::poll_fn(|task_cx| {
            if stopped.as_mut().poll(task_cx).is_ready() {
                return Poll::Ready(Err(McpError::request_cancelled()));
            }
            let result = operation.as_mut().poll(task_cx);
            if matches!(&result, Poll::Ready(Ok(_))) && connection_stop.is_cancel_requested() {
                return Poll::Ready(Err(McpError::request_cancelled()));
            }
            result
        })
        .await
    })
    .await
}

/// Converts request-local deadlines into native cancellation without revoking
/// the future that owns cleanup. The private wire token deliberately does not
/// change the context's cause: a deadline must remain a deadline downstream.
async fn drive_native_request<T>(
    ctx: &McpContext,
    wire_cancellation: &McpRequestCancellation,
    connection_stop: &McpRequestCancellation,
    operation: impl Future<Output = McpResult<T>>,
) -> McpResult<T> {
    drive_native_request_with_priority(
        ctx,
        wire_cancellation,
        connection_stop,
        operation,
        |_| false,
        None,
    )
    .await
}

/// Observes a detached listener owner without replacing the opening request's
/// cancellation domain, which remains part of its managed context authority.
async fn drive_native_listener<T>(
    ctx: &McpContext,
    wire_cancellation: &McpRequestCancellation,
    listener_cancellation: &McpRequestCancellation,
    connection_stop: &McpRequestCancellation,
    operation: impl Future<Output = McpResult<T>>,
    keep_selected_terminal: impl Fn(&McpResult<T>) -> bool,
) -> McpResult<T> {
    drive_native_request_with_priority(
        ctx,
        wire_cancellation,
        connection_stop,
        operation,
        keep_selected_terminal,
        Some(listener_cancellation),
    )
    .await
}

async fn drive_native_request_with_priority<T>(
    ctx: &McpContext,
    wire_cancellation: &McpRequestCancellation,
    connection_stop: &McpRequestCancellation,
    operation: impl Future<Output = McpResult<T>>,
    keep_committed_result: impl Fn(&McpResult<T>) -> bool,
    additional_cancellation: Option<&McpRequestCancellation>,
) -> McpResult<T> {
    let mut operation = std::pin::pin!(operation);
    let request_cancellation = ctx.request_cancellation();
    let mut cancelled = std::pin::pin!(request_cancellation.cancelled());
    let mut stopped = std::pin::pin!(connection_stop.cancelled());
    let mut additional_cancelled =
        additional_cancellation.map(|signal| Box::pin(signal.cancelled()));
    let mut timer = ProxyPollTimer::new(ctx.cx());
    let mut cancellation_error = None;
    std::future::poll_fn(|task_cx| {
        if cancellation_error.is_none()
            && (ctx.ensure_live().is_err()
                || cancelled.as_mut().poll(task_cx).is_ready()
                || stopped.as_mut().poll(task_cx).is_ready()
                || additional_cancelled
                    .as_mut()
                    .is_some_and(|signal| signal.as_mut().poll(task_cx).is_ready()))
        {
            cancellation_error = Some(McpError::request_cancelled());
            wire_cancellation.cancel();
        }

        if let Poll::Ready(result) = operation.as_mut().poll(task_cx) {
            // A committed Task must reach the route registry even when its
            // creation response races downstream cancellation. Otherwise the
            // gateway would lose authority to clean up live upstream work.
            if keep_committed_result(&result) {
                return Poll::Ready(result);
            }
            if cancellation_error.is_none()
                && (ctx.ensure_live().is_err()
                    || cancelled.as_mut().poll(task_cx).is_ready()
                    || stopped.as_mut().poll(task_cx).is_ready()
                    || additional_cancelled
                        .as_mut()
                        .is_some_and(|signal| signal.as_mut().poll(task_cx).is_ready()))
            {
                cancellation_error = Some(McpError::request_cancelled());
            }
            return Poll::Ready(match (result, cancellation_error.take()) {
                // Native cleanup can report a failed cancellation write or
                // terminal transport retirement. That is the actionable
                // failure and must survive the original cancellation cause.
                (Err(error), _) if error.code != McpErrorCode::RequestCancelled => Err(error),
                (_, Some(error)) => Err(error),
                (result, None) => result,
            });
        }

        if cancellation_error.is_some() {
            // Native cleanup has its own bounded caller-runtime timer. It
            // retains exclusive transport ownership until it returns.
            return Poll::Pending;
        }
        if ctx.ensure_live().is_err()
            || cancelled.as_mut().poll(task_cx).is_ready()
            || stopped.as_mut().poll(task_cx).is_ready()
            || additional_cancelled
                .as_mut()
                .is_some_and(|signal| signal.as_mut().poll(task_cx).is_ready())
        {
            cancellation_error = Some(McpError::request_cancelled());
            wire_cancellation.cancel();
            task_cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        match timer.poll(ctx.cx(), Some(ctx), task_cx) {
            Poll::Ready(Ok(())) => {
                timer.restart(ctx.cx());
                task_cx.waker().wake_by_ref();
            }
            Poll::Ready(Err(error)) => {
                cancellation_error = Some(error);
                wire_cancellation.cancel();
                task_cx.waker().wake_by_ref();
            }
            Poll::Pending => {}
        }
        Poll::Pending
    })
    .await
}

fn websocket_upstream_rpc_error(method: &str, error: &JsonRpcError) -> McpError {
    let code = error
        .code
        .as_i32()
        .map(McpErrorCode::from)
        .unwrap_or(McpErrorCode::InternalError);
    match code {
        McpErrorCode::InternalError | McpErrorCode::Custom(_) => McpError::internal_error(format!(
            "Proxy WebSocket upstream rejected {method}: {} ({})",
            error.message, error.code
        )),
        code => McpError {
            code,
            message: error.message.clone(),
            data: error.data.clone(),
        },
    }
}
