//! Caller-driven memory and asynchronous stdio upstreams for composed servers.
//!
//! One asynchronous mutex owns the receive driver. Route preparation only
//! clones that owner; I/O and cancellation cleanup run on the request's Cx.

mod catalog;
pub use catalog::PreparedProxyMemoryCatalogListener;

#[cfg(feature = "tasks")]
mod tasks;
#[cfg(feature = "tasks")]
pub use tasks::{PreparedProxyMemoryTaskListener, PreparedProxyMemoryTaskRequest};

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::task::Poll;

use asupersync::Cx;
use asupersync::sync::{LockError, Mutex, OwnedMutexGuard};
use fastmcp_client::{
    MemoryClient, MemoryRequestEvent, MemorySubscriptionEvent, MemorySubscriptionExecution,
    SubscriptionTimeoutPolicy,
};
use fastmcp_core::{McpContext, McpError, McpErrorCode, McpRequestCancellation, McpResult};
use fastmcp_protocol::common_types::Implementation;
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::{
    ClientCapabilities, Content, CoreRequest, CoreResult, FINAL_LOG_LEVEL_META_KEY,
    FinalProgressNotificationParams, FinalRequestMeta, Prompt, PromptMessage, Resource,
    ResourceContent, ResourceTemplate, ServerDiscoverResult, ServerNotification, Tool,
};

use super::{
    ProgressCallback, ProxyAsyncRequest, ProxyBackend, await_native_admission, catalog_capability,
    check_active_request, discovery_supports_final_capability, discovery_supports_final_completion,
    drive_native_request, drive_native_request_with_priority, inbound_client_capabilities,
    inbound_identity_implementation, inbound_logging_level, relay_native_notification,
    relay_upstream_log_message,
};
use crate::handler::BoxFuture;

/// A modern memory or native asynchronous stdio upstream owned by a proxy.
///
/// Construct this from an idle, discovered [`MemoryClient`] (also named
/// [`fastmcp_client::AsyncStdioClient`] for native I/O), or use
/// [`super::ProxyClient::from_memory`] / [`super::ProxyClient::from_async_stdio`].
/// All four catalogs, tool calls, resource reads, prompt retrieval and completion
/// use the asynchronous proxy APIs. Complete and `input_required` results retain
/// their exact typed payloads. The current context supplies downstream identity,
/// reverse capabilities, progress and logging intent without modifying the
/// connection's configured identity or granting upstream authentication.
///
/// Clones serialize their receive turns. Cancellation flushes the retired
/// request's control before releasing the connection, or closes the transport
/// if bounded cleanup fails. Dropping an active core or control future also
/// closes the transport; no detached owner remains. Dropping a listener
/// queues only its own cancellation for the next receive turn; the gateway's
/// async epilogue flushes it without cancelling sibling listeners. A cancelled
/// mutex waiter has no wire effects. Ordinary core requests never advertise
/// extensions. Tasks additionally
/// require the native client's explicit Tasks policy, admitted upstream discovery,
/// and the gateway's positive retention contract. Catalog and Task listeners
/// release receive custody between bounded turns, retaining separate filters,
/// identities, deadlines and cancellation owners. Unrelated extensions remain
/// unavailable.
#[derive(Clone)]
pub struct ProxyMemoryClient {
    client: Arc<Mutex<MemoryClient>>,
    stop: McpRequestCancellation,
    discovery: Arc<ServerDiscoverResult>,
    client_implementation: Implementation,
    client_capabilities: ClientCapabilities,
    instructions: Option<String>,
    #[cfg(feature = "tasks")]
    tasks_active: bool,
}

impl std::fmt::Debug for ProxyMemoryClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyMemoryClient")
            .field("implementation", &self.discovery.implementation())
            .finish_non_exhaustive()
    }
}

impl ProxyMemoryClient {
    /// Takes exclusive driving ownership of an idle, open native connection.
    ///
    /// Drop completed execution and subscription handles and flush outstanding
    /// controls before transferring the client. The admitted discovery snapshot
    /// determines catalog and completion availability without new I/O.
    pub fn new(client: MemoryClient) -> McpResult<Self> {
        if client.is_closed() {
            return Err(McpError::invalid_request(
                "Proxy memory upstream connection is closed",
            ));
        }
        if client.has_pending_protocol_work() {
            return Err(McpError::invalid_request(
                "Proxy memory upstream still owns a request, subscription, or cleanup",
            ));
        }
        let discovery = Arc::new(client.server_discovery().clone());
        let session = client.session();
        let client_implementation = session.modern_client_implementation();
        let mut client_capabilities = session.client_capabilities().clone();
        client_capabilities.extensions = None;
        let instructions = session.instructions().map(str::to_owned);
        #[cfg(feature = "tasks")]
        let tasks_active = client.tasks_active();
        Ok(Self {
            client: Arc::new(Mutex::new(client)),
            stop: McpRequestCancellation::new(),
            discovery,
            client_implementation,
            client_capabilities,
            instructions,
            #[cfg(feature = "tasks")]
            tasks_active,
        })
    }

    /// Stops admission on every clone, then closes both transport directions.
    ///
    /// An active request or listener is signalled immediately and retains its
    /// native cancellation cleanup before releasing receive custody. Cancelling
    /// or dropping this close wait does not reopen admission; a later close can
    /// finish teardown. The caller must keep driving any active request futures
    /// until their cleanup finishes.
    pub async fn close(&self, cx: &Cx) -> McpResult<()> {
        self.stop.cancel();
        let mut client = OwnedMutexGuard::lock(Arc::clone(&self.client), cx)
            .await
            .map_err(memory_lock_error)?;
        client.close(cx)
    }

    fn ensure_open(&self) -> McpResult<()> {
        if self.stop.is_cancel_requested() {
            return Err(McpError::invalid_request(
                "Proxy memory upstream connection is closing or closed",
            ));
        }
        Ok(())
    }

    async fn lock_open_client(&self, ctx: &McpContext) -> McpResult<OwnedMutexGuard<MemoryClient>> {
        Box::pin(async move {
            self.ensure_open()?;
            await_native_admission(ctx, &self.stop, async {
                OwnedMutexGuard::lock(Arc::clone(&self.client), ctx.cx())
                    .await
                    .map_err(memory_lock_error)
            })
            .await
        })
        .await
    }

    async fn open_subscription(
        &self,
        ctx: &McpContext,
        notifications: fastmcp_protocol::SubscriptionFilter,
        mut metadata: FinalRequestMeta,
    ) -> McpResult<MemorySubscriptionExecution> {
        // Neither progress nor request logs belong to a subscription.
        metadata.additional_metadata.remove("progressToken");
        metadata
            .additional_metadata
            .remove(FINAL_LOG_LEVEL_META_KEY);
        let client = self.lock_open_client(ctx).await?;
        let mut turn = MemoryTurn {
            client,
            cx: ctx.cx().clone(),
            retired: false,
        };
        let cancellation = McpRequestCancellation::new();
        let opening = Box::pin(drive_native_request(
            ctx,
            &cancellation,
            &self.stop,
            turn.client.subscribe_with_metadata(
                ctx.cx(),
                &cancellation,
                notifications,
                SubscriptionTimeoutPolicy::default(),
                metadata,
            ),
        ))
        .await;
        let execution = match opening {
            Ok(execution) => execution,
            Err(error) => return turn.finish(Err(error)).await,
        };
        // Once the first byte is written, a retiring sibling cannot insert
        // its control into this line. Finish it before handing back custody,
        // even if nobody ever polls the newly opened listener.
        turn.client.flush_deferred_controls(ctx.cx()).await?;
        // Cleanup itself can suspend. A late stop must also retire the new
        // execution, without cancelling unrelated owners on this connection.
        if let Err(error) = check_active_request(ctx, &self.stop) {
            drop(execution);
            return turn.finish(Err(error)).await;
        }
        turn.retired = true;
        Ok(execution)
    }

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
}

/// Sealed proof that native cancellation cleanup retains connection custody.
#[doc(hidden)]
pub struct PreparedProxyMemoryRequest {
    backend: ProxyMemoryClient,
    allow_tasks: bool,
}

impl PreparedProxyMemoryRequest {
    pub(super) fn into_execution(self) -> Box<dyn ProxyAsyncRequest> {
        Box::new(MemoryCoreRequest {
            backend: self.backend,
            allow_tasks: self.allow_tasks,
        })
    }
}

struct MemoryCoreRequest {
    backend: ProxyMemoryClient,
    allow_tasks: bool,
}

/// Dropped futures cannot leave an unobserved remote execution alive on an
/// idle route. Explicit cancellation instead gets a bounded graceful flush.
struct MemoryTurn {
    client: OwnedMutexGuard<MemoryClient>,
    cx: Cx,
    retired: bool,
}

impl MemoryTurn {
    // The execution has dropped and elected its cancellation before cleanup.
    // Keep custody through the write. Preserve the original failure unless
    // generic cancellation would hide a more specific cleanup failure.
    async fn finish<T>(mut self, result: McpResult<T>) -> McpResult<T> {
        let cleanup = self.client.flush_deferred_controls(&self.cx).await;
        self.retired = cleanup.is_ok();
        match (result, cleanup) {
            (Err(error), Err(cleanup))
                if error.code == McpErrorCode::RequestCancelled
                    && cleanup.code != McpErrorCode::RequestCancelled =>
            {
                Err(cleanup)
            }
            (Err(error), _) | (Ok(_), Err(error)) => Err(error),
            (Ok(result), Ok(())) => Ok(result),
        }
    }
}

impl Drop for MemoryTurn {
    fn drop(&mut self) {
        if !self.retired {
            let _ = self.client.close(&self.cx);
        }
    }
}

/// An active core/control request may own the driver until its result arrives,
/// because identifier-free logs must retain one downstream request owner. Its
/// receive turns still correlate subscription frames into independent queues.
/// Drain those queues while waiting for the driver instead of parking behind
/// the unrelated response. The enclosing native wait supplies bounded wakeups;
/// this helper neither reads concurrently nor borrows another request's logs.
async fn next_native_subscription_event(
    connection: &Arc<Mutex<MemoryClient>>,
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    execution: &mut MemorySubscriptionExecution,
) -> McpResult<Option<MemorySubscriptionEvent>> {
    use std::ops::ControlFlow;

    let turn = {
        let mut acquiring = std::pin::pin!(OwnedMutexGuard::lock(Arc::clone(connection), cx));
        let mut first_poll = true;
        std::future::poll_fn(|task_cx| {
            if let Poll::Ready(client) = acquiring.as_mut().poll(task_cx) {
                return Poll::Ready(client.map(ControlFlow::Continue).map_err(memory_lock_error));
            }
            // A busy driver owns cleanup and its own receive budget. Give it
            // a chance to run before draining a separately buffered event.
            if std::mem::take(&mut first_poll) {
                task_cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match execution.try_next_event(cx, cancellation) {
                Ok(Some(event)) => Poll::Ready(Ok(ControlFlow::Break(event))),
                Ok(None) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            }
        })
        .await?
    };
    let mut client = match turn {
        ControlFlow::Break(event) => return Ok(Some(event)),
        ControlFlow::Continue(client) => client,
    };
    // No await may separate dequeue from delivery, including for Terminal.
    let event = client
        .poll_subscription_event_for_proxy(cx, cancellation, execution)
        .await;
    let _ = client.take_server_notifications();
    event
}

impl ProxyAsyncRequest for MemoryCoreRequest {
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
            if request.era() != ProtocolEra::Modern2026
                || !matches!(
                    request.method(),
                    "tools/list"
                        | "resources/list"
                        | "resources/templates/list"
                        | "prompts/list"
                        | "tools/call"
                        | "resources/read"
                        | "prompts/get"
                        | "completion/complete"
                )
            {
                return Err(McpError::invalid_request(
                    "Proxy memory upstream does not implement this core method or era",
                ));
            }
            let method = request.method();
            if self.allow_tasks && method != "tools/call" {
                return Err(McpError::invalid_request(
                    "Proxy memory Tasks may only produce a Task from tools/call",
                ));
            }
            let mut parameters = request
                .encode_params()
                .map_err(|error| {
                    McpError::invalid_params(format!(
                        "Proxy memory parameters are invalid: {error}"
                    ))
                })?
                .ok_or_else(|| McpError::invalid_params("Proxy memory request needs parameters"))?;
            let metadata = if self.allow_tasks {
                #[cfg(feature = "tasks")]
                {
                    self.backend.task_request_metadata(ctx)?
                }
                #[cfg(not(feature = "tasks"))]
                {
                    return Err(McpError::invalid_request(
                        "Proxy memory Tasks require the Tasks feature",
                    ));
                }
            } else {
                self.backend.request_metadata(ctx)?
            };
            let implementation = metadata
                .client_info
                .clone()
                .expect("proxy metadata always includes an admitted implementation");
            let capabilities = metadata.client_capabilities.clone();
            parameters
                .as_object_mut()
                .ok_or_else(|| {
                    McpError::invalid_params("Proxy memory request parameters must be an object")
                })?
                .insert(
                    "_meta".to_owned(),
                    serde_json::to_value(metadata).map_err(McpError::from)?,
                );

            let client = self.backend.lock_open_client(ctx).await?;
            ctx.checkpoint()?;
            let mut turn = MemoryTurn {
                client,
                cx: ctx.cx().clone(),
                retired: false,
            };
            // A previously retained identifier-free notification cannot acquire
            // the identity of the next downstream caller.
            let _ = turn.client.take_server_notifications();
            let cancellation = McpRequestCancellation::new();
            let stop = &self.backend.stop;
            let result = drive_native_request_with_priority(ctx, &cancellation, stop, async {
                let mut execution = if self.allow_tasks {
                    #[cfg(feature = "tasks")]
                    { turn.client.execute_task_core_for_proxy(
                        ctx.cx(), &cancellation, parameters, &implementation, &capabilities,
                    ).await? }
                    #[cfg(not(feature = "tasks"))]
                    { return Err(McpError::invalid_request("Proxy memory Tasks require the Tasks feature")); }
                } else {
                    turn.client.execute_core_for_proxy(
                        ctx.cx(), &cancellation, method, parameters, &implementation, &capabilities,
                    ).await?
                };
                let mut invalid_log = false;
                loop {
                    if check_active_request(ctx, stop).is_err() {
                        cancellation.cancel();
                    }
                    let event = turn.client.next_event_with_server_notifications(
                        ctx.cx(), &cancellation, &mut execution, &mut |notification| {
                            if notification.method != "notifications/message" {
                                return;
                            }
                            relay_native_notification(ctx, &cancellation, stop, || {
                                if let Ok(ServerNotification::Message(message)) =
                                    ServerNotification::decode(&notification)
                                {
                                    relay_upstream_log_message(ctx, &message);
                                } else {
                                    invalid_log = true;
                                    cancellation.cancel();
                                }
                            });
                        },
                    ).await;
                    if invalid_log {
                        // Cancellation retires a pending call before any more reads.
                        // A receipt elected during flush can still be behind buffered
                        // progress. Discard that progress without relaying it.
                        match event {
                            Ok(Some(MemoryRequestEvent::Notification(_))) if self.allow_tasks => {
                                continue;
                            }
                            Ok(Some(MemoryRequestEvent::Result(result)))
                                if self.allow_tasks && super::final_result_retains_task(&result) =>
                            {
                                return Ok(*result);
                            }
                            _ => return Err(McpError::invalid_request(
                                "Proxy memory upstream returned an invalid log notification",
                            )),
                        }
                    }
                    match event? {
                        Some(MemoryRequestEvent::Notification(notification)) => {
                            if cancellation.is_cancel_requested() {
                                continue;
                            }
                            match ServerNotification::decode(&notification) {
                                Ok(ServerNotification::Progress(progress)) => {
                                    relay_native_notification(ctx, &cancellation, stop, || {
                                        on_progress(progress);
                                    });
                                }
                                _ => return Err(McpError::invalid_request(
                                    "Proxy memory upstream returned invalid owned progress",
                                )),
                            }
                        }
                        Some(MemoryRequestEvent::Result(result)) => return Ok(*result),
                        None => return Err(McpError::internal_error(
                            "Proxy memory upstream ended without a result",
                        )),
                    }
                }
            }, |result| self.allow_tasks && result.as_ref().is_ok_and(super::final_result_retains_task), None).await;
            if result.as_ref().is_ok_and(super::final_result_retains_task) {
                // A received creation receipt must reach the gateway registry
                // even when its caller stopped in the same receive turn. It
                // is the only authority to map or clean up the committed Task.
                // A listener can retire while this request owns the driver.
                // Settle its queued control before releasing custody, without
                // allowing cleanup failure to discard the committed receipt.
                // MemoryTurn fences the connection when cleanup cannot finish.
                turn.retired = turn.client.flush_deferred_controls(ctx.cx()).await.is_ok();
                return result;
            }
            let result = turn.finish(result).await?;
            check_active_request(ctx, stop)?;
            Ok(result)
        })
    }
}

impl ProxyBackend for ProxyMemoryClient {
    fn async_protocol_era(&self) -> Option<ProtocolEra> {
        Some(ProtocolEra::Modern2026)
    }

    fn supports_catalog_method(&self, method: &str) -> McpResult<bool> {
        discovery_supports_final_capability(&self.discovery, catalog_capability(method)?)
    }

    fn prepare_native_memory_request(&mut self) -> McpResult<Option<PreparedProxyMemoryRequest>> {
        self.ensure_open()?;
        Ok(Some(PreparedProxyMemoryRequest {
            backend: self.clone(),
            allow_tasks: false,
        }))
    }

    fn supports_catalog_listener(&mut self) -> McpResult<bool> {
        Ok(true)
    }

    fn prepare_native_memory_catalog_listener(
        &mut self,
        notifications: fastmcp_protocol::SubscriptionFilter,
    ) -> McpResult<Option<PreparedProxyMemoryCatalogListener>> {
        self.ensure_open()?;
        Ok(Some(PreparedProxyMemoryCatalogListener::new(
            self.clone(),
            notifications,
        )?))
    }

    #[cfg(feature = "tasks")]
    fn prepare_native_memory_tasks_core_request(
        &mut self,
    ) -> McpResult<Option<PreparedProxyMemoryRequest>> {
        self.require_tasks_relay()?;
        Ok(Some(PreparedProxyMemoryRequest {
            backend: self.clone(),
            allow_tasks: true,
        }))
    }

    #[cfg(feature = "tasks")]
    fn supports_final_tasks_relay(&mut self) -> McpResult<bool> {
        Ok(self.require_tasks_relay().is_ok())
    }

    #[cfg(feature = "tasks")]
    fn start_final_task_request(
        &mut self,
        operation: super::ProxyFinalTaskOperation,
    ) -> McpResult<Option<super::ProxyFinalTaskRequest>> {
        self.require_tasks_relay()?;
        Ok(Some(super::ProxyFinalTaskRequest {
            kind: super::ProxyFinalTaskRequestKind::Memory(Box::new(
                PreparedProxyMemoryTaskRequest::new(self.clone(), operation),
            )),
        }))
    }

    #[cfg(feature = "tasks")]
    fn start_final_task_listener(
        &mut self,
        notifications: fastmcp_protocol::SubscriptionFilter,
    ) -> McpResult<Option<super::ProxyFinalTaskListenerRequest>> {
        self.require_tasks_relay()?;
        Ok(Some(super::ProxyFinalTaskListenerRequest {
            kind: super::ProxyFinalTaskListenerRequestKind::Memory(Box::new(
                PreparedProxyMemoryTaskListener::new(self.clone(), notifications),
            )),
        }))
    }

    fn supports_completion(&mut self) -> McpResult<bool> {
        discovery_supports_final_completion(&self.discovery)
    }

    fn upstream_instructions(&self) -> McpResult<Option<String>> {
        Ok(self.instructions.clone())
    }

    fn upstream_implementation(&self) -> McpResult<Option<Implementation>> {
        Ok(self.discovery.implementation().cloned())
    }

    fn list_tools(&mut self) -> McpResult<Vec<Tool>> {
        Err(memory_requires_async())
    }
    fn list_resources(&mut self) -> McpResult<Vec<Resource>> {
        Err(memory_requires_async())
    }
    fn list_resource_templates(&mut self) -> McpResult<Vec<ResourceTemplate>> {
        Err(memory_requires_async())
    }
    fn list_prompts(&mut self) -> McpResult<Vec<Prompt>> {
        Err(memory_requires_async())
    }
    fn call_tool(&mut self, _name: &str, _arguments: serde_json::Value) -> McpResult<Vec<Content>> {
        Err(memory_requires_async())
    }
    fn call_tool_with_progress(
        &mut self,
        _name: &str,
        _arguments: serde_json::Value,
        _on_progress: ProgressCallback<'_>,
    ) -> McpResult<Vec<Content>> {
        Err(memory_requires_async())
    }
    fn read_resource(&mut self, _uri: &str) -> McpResult<Vec<ResourceContent>> {
        Err(memory_requires_async())
    }
    fn get_prompt(
        &mut self,
        _name: &str,
        _arguments: HashMap<String, String>,
    ) -> McpResult<Vec<PromptMessage>> {
        Err(memory_requires_async())
    }
}

fn memory_requires_async() -> McpError {
    McpError::invalid_request(
        "Native memory and asynchronous stdio proxy requests require the asynchronous ProxyClient APIs",
    )
}

fn memory_lock_error(error: LockError) -> McpError {
    match error {
        LockError::Cancelled => McpError::request_cancelled(),
        LockError::TimedOut(_) => {
            McpError::internal_error("Timed out acquiring the proxy memory connection")
        }
        LockError::Poisoned | LockError::PolledAfterCompletion => {
            McpError::internal_error("Proxy memory connection lock is unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::Mutex as StdMutex;
    use std::task::Context;
    use std::time::Duration;

    use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_core::{
        ClientCapabilityInfo, ClientImplementationInfo, McpLogLevel, NotificationSender,
        ProgressReporter,
    };
    use fastmcp_protocol::{
        ClientInfo, FinalCoreResult, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, RequestId,
        SubscriptionFilter,
    };
    use fastmcp_transport::memory::{MemoryTransport, create_memory_transport_pair_with_capacity};
    use serde_json::{Value, json};

    use crate::proxy::{
        ProxyCatalogListenerEvent, ProxyClient, ProxyPromptCatalog, ProxyResourceCatalog,
        ProxyResourceTemplateCatalog, ProxyToolCatalog, ProxyUpstreamAdapter,
        finish_proxy_catalog_listener,
    };

    fn run<F: Future<Output = ()>>(test: impl FnOnce(Cx) -> F) {
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            assert!(cx.blocking_pool_handle().is_none());
            asupersync::time::timeout(cx.now(), Duration::from_secs(5), test(cx))
                .await
                .expect("native proxy progresses on its caller runtime without a blocking pool");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    fn info() -> ClientInfo {
        ClientInfo {
            name: "configured-gateway".to_owned(),
            version: "1".to_owned(),
        }
    }

    fn discovery(capabilities: Value) -> Value {
        json!({
            "resultType":"complete", "supportedVersions":["2026-07-28"],
            "capabilities":capabilities, "ttlMs":0, "cacheScope":"private",
            "instructions":"Use the native upstream",
            "_meta":{"io.modelcontextprotocol/serverInfo":{"name":"native-peer","version":"1"}}
        })
    }

    fn response(id: i64, result: Value) -> JsonRpcMessage {
        JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), result))
    }

    async fn connected(cx: &Cx, capabilities: Value) -> (MemoryClient, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(16);
        peer.send_async(cx, &response(1, discovery(capabilities)))
            .await
            .unwrap();
        let client = MemoryClient::connect(cx, transport, info(), ClientCapabilities::default())
            .await
            .unwrap();
        receive(cx, &mut peer, "server/discover", Some(1)).await;
        (client, peer)
    }

    async fn receive(
        cx: &Cx,
        peer: &mut MemoryTransport,
        method: &str,
        id: Option<i64>,
    ) -> JsonRpcRequest {
        let JsonRpcMessage::Request(request) = peer.recv_async(cx).await.unwrap() else {
            panic!("expected an upstream request");
        };
        assert_eq!(request.method, method);
        assert_eq!(request.id, id.map(RequestId::Number));
        request
    }

    async fn request(
        proxy: &ProxyClient,
        ctx: &McpContext,
        method: &str,
        parameters: Value,
    ) -> CoreResult {
        proxy
            .try_custom_async_request(ctx, method, parameters)
            .await
            .unwrap()
            .unwrap()
    }

    async fn pending<F: Future + ?Sized>(mut future: Pin<&mut F>) {
        std::future::poll_fn(|task_cx| {
            assert!(future.as_mut().poll(task_cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    fn catalog_filter() -> SubscriptionFilter {
        SubscriptionFilter {
            tools_list_changed: Some(true),
            resource_subscriptions: Some(vec!["memory://item".to_owned()]),
            ..SubscriptionFilter::default()
        }
    }

    fn catalog_notification(method: &str, id: i64, mut params: Value) -> JsonRpcMessage {
        params.as_object_mut().unwrap().insert(
            "_meta".to_owned(),
            json!({"io.modelcontextprotocol/subscriptionId":id}),
        );
        JsonRpcMessage::Request(JsonRpcRequest::notification(method, Some(params)))
    }

    fn catalog_acknowledgement(id: i64) -> JsonRpcMessage {
        catalog_notification(
            "notifications/subscriptions/acknowledged",
            id,
            json!({"notifications":catalog_filter()}),
        )
    }

    #[test]
    fn native_memory_catalogs_follow_all_pages_and_declared_capabilities() {
        run(|cx| async move {
            let (client, mut peer) = connected(
                &cx,
                json!({"tools":{}, "resources":{}, "prompts":{}, "completions":{}}),
            )
            .await;
            for (id, result) in [
                (
                    2,
                    json!({"resultType":"complete", "tools":[{"name":"first","inputSchema":{"type":"object"}}], "nextCursor":"page-2", "ttlMs":50, "cacheScope":"private"}),
                ),
                (
                    3,
                    json!({"resultType":"complete", "tools":[{"name":"second","inputSchema":{"type":"object"}}], "ttlMs":25, "cacheScope":"private"}),
                ),
                (
                    4,
                    json!({"resultType":"complete", "resources":[{"uri":"memory://item","name":"item"}], "ttlMs":0, "cacheScope":"private"}),
                ),
                (
                    5,
                    json!({"resultType":"complete", "resourceTemplates":[{"uriTemplate":"memory://{item}","name":"items"}], "ttlMs":0, "cacheScope":"private"}),
                ),
                (
                    6,
                    json!({"resultType":"complete", "prompts":[{"name":"greet"}], "ttlMs":0, "cacheScope":"private"}),
                ),
            ] {
                peer.send_async(&cx, &response(id, result)).await.unwrap();
            }
            let proxy = ProxyClient::from_memory(client, 17).unwrap();
            let binding = proxy.upstream_binding().unwrap();
            assert_eq!(binding.adapter(), ProxyUpstreamAdapter::ModernMemory);
            assert_eq!(binding.configuration_generation(), 17);
            assert!(proxy.supports_completion().unwrap());
            let catalog = proxy.catalog_typed_with_cx(&cx).await.unwrap();
            let ProxyToolCatalog::Final(tools) = catalog.tools else {
                panic!("final tools");
            };
            assert_eq!(
                tools
                    .entries
                    .iter()
                    .map(|tool| tool.name.as_str())
                    .collect::<Vec<_>>(),
                ["first", "second"]
            );
            let ProxyResourceCatalog::Final(resources) = catalog.resources else {
                panic!("final resources");
            };
            assert_eq!(resources.entries[0].uri.as_str(), "memory://item");
            let ProxyResourceTemplateCatalog::Final(templates) = catalog.resource_templates else {
                panic!("final templates");
            };
            assert_eq!(templates.entries[0].uri_template, "memory://{item}");
            let ProxyPromptCatalog::Final(prompts) = catalog.prompts else {
                panic!("final prompts");
            };
            assert_eq!(prompts.entries[0].name, "greet");
            receive(&cx, &mut peer, "tools/list", Some(2)).await;
            let second = receive(&cx, &mut peer, "tools/list", Some(3)).await;
            assert_eq!(second.params.unwrap()["cursor"], "page-2");
            receive(&cx, &mut peer, "resources/list", Some(4)).await;
            receive(&cx, &mut peer, "resources/templates/list", Some(5)).await;
            receive(&cx, &mut peer, "prompts/list", Some(6)).await;

            let (client, _peer) = connected(&cx, json!({})).await;
            let mut backend = ProxyMemoryClient::new(client).unwrap();
            assert!(!backend.supports_completion().unwrap());
            assert!(backend.supports_catalog_listener().unwrap());
            #[cfg(feature = "tasks")]
            assert!(!backend.supports_final_tasks_relay().unwrap());
            let proxy = ProxyClient::from_backend(backend);
            let empty = proxy.catalog_typed_with_cx(&cx).await.unwrap();
            let ProxyToolCatalog::Final(tools) = empty.tools else {
                panic!("final tools");
            };
            assert!(tools.entries.is_empty());
        });
    }

    #[test]
    fn native_memory_core_results_retain_exact_members_and_explicit_mrtr_continuations() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let proxy = ProxyClient::from_memory(client, 0).unwrap();
            let ctx = McpContext::new(cx.clone(), 7)
                .with_client_capabilities(ClientCapabilityInfo::new().with_roots(false));
            let cases = [
                (
                    "tools/call",
                    json!({"name":"echo","arguments":{}}),
                    r#"{"resultType":"complete","content":[{"type":"text","text":"ok"}],"peerExtra":{"exact":1.20e+4}}"#,
                ),
                (
                    "resources/read",
                    json!({"uri":"memory://item"}),
                    r#"{"resultType":"complete","contents":[{"uri":"memory://item","text":"ok"}],"ttlMs":5,"cacheScope":"private","peerExtra":{"exact":1.20e+4}}"#,
                ),
                (
                    "prompts/get",
                    json!({"name":"greet","arguments":{}}),
                    r#"{"resultType":"complete","messages":[{"role":"user","content":{"type":"text","text":"ok"}}],"peerExtra":{"exact":1.20e+4}}"#,
                ),
                (
                    "completion/complete",
                    json!({"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"name","value":"a"}}),
                    r#"{"resultType":"complete","completion":{"values":["Ada"]},"peerExtra":{"exact":1.20e+4}}"#,
                ),
            ];
            for (index, (method, parameters, source)) in cases.into_iter().enumerate() {
                let id = 2 + i64::try_from(index).unwrap();
                peer.send_async(&cx, &response(id, serde_json::from_str(source).unwrap()))
                    .await
                    .unwrap();
                let result = request(&proxy, &ctx, method, parameters).await;
                assert_eq!(result.method(), method);
                assert!(result.encode().unwrap().contains("1.20e+4"));
                receive(&cx, &mut peer, method, Some(id)).await;
            }
            peer.send_async(&cx, &response(6, json!({
                "resultType":"input_required", "inputRequests":{"roots":{"method":"roots/list"}},
                "requestState":"resume-token", "peerExtra":{"round":1}
            }))).await.unwrap();
            let required = request(
                &proxy,
                &ctx,
                "tools/call",
                json!({"name":"interactive","arguments":{}}),
            )
            .await;
            let value: Value = serde_json::from_str(&required.encode().unwrap()).unwrap();
            assert_eq!(value["resultType"], "input_required");
            assert_eq!(value["requestState"], "resume-token");
            assert_eq!(value["peerExtra"]["round"], 1);
            receive(&cx, &mut peer, "tools/call", Some(6)).await;
            peer.send_async(
                &cx,
                &response(7, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            request(
                &proxy,
                &ctx,
                "tools/call",
                json!({
                    "name":"interactive", "arguments":{}, "requestState":"resume-token",
                    "inputResponses":{"roots":{"roots":[]}}
                }),
            )
            .await;
            let resumed = receive(&cx, &mut peer, "tools/call", Some(7))
                .await
                .params
                .unwrap();
            assert_eq!(resumed["requestState"], "resume-token");
            assert_eq!(resumed["inputResponses"], json!({"roots":{"roots":[]}}));
        });
    }

    #[derive(Default)]
    struct Notifications {
        progress: StdMutex<Vec<String>>,
        logs: StdMutex<Vec<Value>>,
    }

    impl NotificationSender for Notifications {
        fn send_progress(&self, _: f64, _: Option<f64>, _: Option<&str>) {
            panic!("modern proxy must not round exact progress through f64");
        }
        fn send_progress_exact(
            &self,
            progress: serde_json::Number,
            _: Option<serde_json::Number>,
            _: Option<&str>,
        ) {
            self.progress.lock().unwrap().push(progress.to_string());
        }
        fn send_log(&self, _: McpLogLevel, _: Option<&str>, data: Value) {
            self.logs.lock().unwrap().push(data);
        }
    }

    #[test]
    fn native_memory_metadata_is_request_local_and_notifications_are_owned() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"logging":{}})).await;
            let proxy = ProxyClient::from_memory(client, 0).unwrap();
            let sink = Arc::new(Notifications::default());
            let ctx = McpContext::new(cx.clone(), 8)
                .with_final_request_surface(true)
                .with_client_implementation(ClientImplementationInfo::new("downstream", "2"))
                .with_client_capabilities(ClientCapabilityInfo::new().with_roots(true).with_tasks())
                .with_min_log_level(Some(McpLogLevel::Info))
                .with_log_sender(sink.clone())
                .with_progress_reporter(ProgressReporter::with_marker(
                    json!("owned"),
                    sink.clone(),
                ));
            let mut call = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            ));
            pending(call.as_mut()).await;
            let outbound = receive(&cx, &mut peer, "tools/call", Some(2))
                .await
                .params
                .unwrap();
            let metadata = &outbound["_meta"];
            assert_eq!(
                metadata["io.modelcontextprotocol/clientInfo"]["name"],
                "downstream"
            );
            assert_eq!(
                metadata["io.modelcontextprotocol/clientCapabilities"]["roots"]["listChanged"],
                true
            );
            assert!(
                metadata["io.modelcontextprotocol/clientCapabilities"]
                    .get("extensions")
                    .is_none()
            );
            assert_eq!(metadata["io.modelcontextprotocol/logLevel"], "info");
            assert_eq!(metadata["progressToken"], "owned");
            for source in [
                r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"someone-else","progress":999}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":{"stage":"running"}}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"owned","progress":1.20e+4}}"#,
            ] {
                peer.send_async(&cx, &serde_json::from_str(source).unwrap())
                    .await
                    .unwrap();
            }
            pending(call.as_mut()).await;
            assert_eq!(*sink.logs.lock().unwrap(), vec![json!({"stage":"running"})]);
            assert_eq!(*sink.progress.lock().unwrap(), vec!["1.20e+4".to_owned()]);
            peer.send_async(
                &cx,
                &response(2, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            call.await.unwrap().unwrap();
            peer.send_async(
                &cx,
                &response(3, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            let other = McpContext::new(cx.clone(), 9);
            request(
                &proxy,
                &other,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            let next = receive(&cx, &mut peer, "tools/call", Some(3))
                .await
                .params
                .unwrap();
            assert_eq!(
                next["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                "configured-gateway"
            );
            assert!(
                next["_meta"]["io.modelcontextprotocol/clientCapabilities"]
                    .get("roots")
                    .is_none()
            );
            assert!(next["_meta"].get("progressToken").is_none());
            assert!(
                next["_meta"]
                    .get("io.modelcontextprotocol/logLevel")
                    .is_none()
            );
        });
    }

    #[test]
    fn native_memory_cancel_flushes_control_and_reuses_connection() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let proxy = ProxyClient::from_memory(client, 0).unwrap();
            let cancelled = McpRequestCancellation::new();
            let ctx = McpContext::new(cx.clone(), 10).with_request_cancellation(cancelled.clone());
            let mut call = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"slow","arguments":{}}),
            ));
            pending(call.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            cancelled.cancel();
            assert_eq!(call.await.unwrap_err().code, McpErrorCode::RequestCancelled);
            let cancel = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancel.params.unwrap()["requestId"], 2);
            peer.send_async(
                &cx,
                &response(3, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            request(
                &proxy,
                &McpContext::new(cx.clone(), 11),
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            receive(&cx, &mut peer, "tools/call", Some(3)).await;
        });
    }

    #[test]
    fn native_memory_revoked_waiters_leave_unpublished_ids_available() {
        run(|cx| async move {
            for wait_for_lock in [false, true] {
                for revoke in [false, true] {
                    let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
                    let caps = json!({"tools":{},"resources":{}});
                    peer.send_async(&cx, &response(1, discovery(caps)))
                        .await
                        .unwrap();
                    let client =
                        MemoryClient::connect(&cx, transport, info(), ClientCapabilities::default())
                            .await
                            .unwrap();
                    receive(&cx, &mut peer, "server/discover", Some(1)).await;
                    let backend = ProxyMemoryClient::new(client).unwrap();
                    let proxy = ProxyClient::from_backend(backend.clone());
                    let live = McpContext::new(cx.clone(), 101);
                    // Keep the only outbound slot full. In the lock case the
                    // waiter cannot even start reserving that slot yet.
                    let mut first = proxy
                        .open_catalog_listener_async(&live, catalog_filter())
                        .await
                        .unwrap();
                    let guard = wait_for_lock.then(|| backend.client.try_lock_owned().unwrap());
                    let retired = McpRequestCancellation::new();
                    let caller = fastmcp_core::AuthContext::with_subject("caller")
                        .with_verification_cancellation(retired.clone());
                    let ctx = McpContext::new(cx.clone(), 102).with_auth(caller);
                    let mut opening =
                        Box::pin(proxy.open_catalog_listener_async(&ctx, catalog_filter()));
                    pending(opening.as_mut()).await;
                    if revoke {
                        assert!(retired.cancel());
                    }
                    // Release capacity before the next poll. A mutex waiter
                    // must observe revocation even with the lock still held.
                    receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
                    let mut second = if revoke {
                        let error = opening.await.err().expect("retired waiter must fail");
                        assert_eq!(error.code, McpErrorCode::ResourceForbidden);
                        assert!(ctx.ensure_live().is_ok());
                        drop(guard);
                        proxy
                            .open_catalog_listener_async(&live, catalog_filter())
                            .await
                            .unwrap()
                    } else {
                        if wait_for_lock {
                            pending(opening.as_mut()).await;
                        }
                        drop(guard);
                        opening.await.unwrap()
                    };
                    receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;
                    for (listener, id) in [(&mut second, 3), (&mut first, 2)] {
                        finish_proxy_catalog_listener(listener.as_mut()).await;
                        let control =
                            receive(&cx, &mut peer, "notifications/cancelled", None).await;
                        assert_eq!(control.params.unwrap()["requestId"], id);
                    }
                    backend.close(&cx).await.unwrap();
                }
            }
        });
    }

    #[test]
    fn native_memory_revoked_driver_retires_only_its_published_owner() {
        run(|cx| async move {
            for revoke_route in [false, true] {
                let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
                let partition = fastmcp_core::Sha256Digest::from_bytes([31; 32]);
                let owner = fastmcp_core::AuthContext::with_subject("owner")
                    .with_session_owner(partition);
                let route = McpRequestCancellation::new();
                let caller = McpRequestCancellation::new();
                let registration = owner.clone().with_verification_cancellation(route.clone());
                let proxy = ProxyClient::from_memory(client, 21)
                    .unwrap()
                    .bind_private_owner(registration, 21)
                    .unwrap();
                let live = McpContext::new(cx.clone(), 103).with_auth(owner.clone());
                let ctx = McpContext::new(cx.clone(), 104)
                    .with_auth(owner.with_verification_cancellation(caller.clone()));
                let mut listener = proxy
                    .open_catalog_listener_async(&live, catalog_filter())
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
                let mut call = Box::pin(proxy.call_tool_typed_async(&ctx, "echo", json!({})));
                pending(call.as_mut()).await;
                receive(&cx, &mut peer, "tools/call", Some(3)).await;
                let retired = if revoke_route { &route } else { &caller };
                assert!(retired.cancel());
                peer.send_async(
                    &cx,
                    &response(3, json!({"resultType":"complete","content":[]})),
                )
                .await
                .unwrap();
                assert_eq!(call.await.unwrap_err().code, McpErrorCode::ResourceForbidden);
                assert!(ctx.ensure_live().is_ok());
                let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
                assert_eq!(control.params.unwrap()["requestId"], 3);
                peer.send_async(&cx, &catalog_acknowledgement(2))
                    .await
                    .unwrap();
                let token = McpRequestCancellation::new();
                let event = listener.next_async(&cx, &token).await;
                if revoke_route {
                    assert_eq!(event.unwrap_err().code, McpErrorCode::ResourceForbidden);
                } else {
                    assert!(matches!(
                        event.unwrap(),
                        ProxyCatalogListenerEvent::Acknowledged(filter)
                            if filter == catalog_filter()
                    ));
                }
                assert!(!token.is_cancel_requested());
                finish_proxy_catalog_listener(listener.as_mut()).await;
                let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
                assert_eq!(control.params.unwrap()["requestId"], 2);
            }
        });
    }

    #[test]
    fn native_memory_rechecks_queued_listener_authority() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let guard = OwnedMutexGuard::lock(backend.client.clone(), &cx)
                .await
                .unwrap();
            let mut listener = crate::proxy::tests::queued_private_listener(
                &cx,
                backend.clone(),
                ProxyUpstreamAdapter::ModernMemory,
                guard,
            )
            .await;
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            finish_proxy_catalog_listener(listener.as_mut()).await;
            drop(listener);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_cancelled_mutex_waiter_has_no_wire_effect_and_drop_retires_active_owner() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let guard = OwnedMutexGuard::lock(backend.client.clone(), &cx)
                .await
                .unwrap();
            let cancelled = McpRequestCancellation::new();
            let ctx = McpContext::new(cx.clone(), 12).with_request_cancellation(cancelled.clone());
            let mut waiting = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"waiting","arguments":{}}),
            ));
            pending(waiting.as_mut()).await;
            cancelled.cancel();
            assert_eq!(
                waiting.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            drop(guard);
            let live = McpContext::new(cx.clone(), 13);
            let mut active = Box::pin(proxy.try_custom_async_request(
                &live,
                "tools/call",
                json!({"name":"active","arguments":{}}),
            ));
            pending(active.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            drop(active);
            let guard = OwnedMutexGuard::lock(backend.client.clone(), &cx)
                .await
                .unwrap();
            assert!(guard.is_closed());
            assert!(peer.recv_async(&cx).await.is_err());
        });
    }

    #[test]
    fn native_memory_close_retires_silent_core_and_queued_work_without_stopping_other_connections()
    {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let mut backend = ProxyMemoryClient::new(client).unwrap();
            let prepared = backend.prepare_native_memory_request().unwrap().unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 101);
            let mut active = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"silent","arguments":{}}),
            ));
            pending(active.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            let mut queued = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"queued","arguments":{}}),
            ));
            pending(queued.as_mut()).await;

            let (other_client, mut other_peer) = connected(&cx, json!({"tools":{}})).await;
            let other = ProxyMemoryClient::new(other_client).unwrap();
            let other_proxy = ProxyClient::from_backend(other.clone());
            let mut closing = Box::pin(backend.close(&cx));
            pending(closing.as_mut()).await;
            assert_eq!(
                queued.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert!(!ctx.request_cancellation().is_cancel_requested());
            assert!(cx.checkpoint().is_ok());

            // Abandoning only the close waiter must not reopen admission.
            drop(closing);
            assert_eq!(
                active.await.unwrap_err().code,
                McpErrorCode::RequestCancelled,
                "a silent peer cannot keep close waiting for its result"
            );
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);
            let old_request = CoreRequest::decode(
                ProtocolEra::Modern2026,
                "tools/call",
                Some(&json!({
                    "name": "prepared",
                    "arguments": {},
                    "_meta": FinalRequestMeta::new(ClientCapabilities::default()),
                })),
            )
            .unwrap();
            assert_eq!(
                prepared
                    .into_execution()
                    .execute(&ctx, old_request, &mut |_| {})
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );
            assert!(backend.prepare_native_memory_request().is_err());
            assert_eq!(
                proxy
                    .try_custom_async_request(&ctx, "tools/call", json!({"name":"new"}))
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );

            other_peer
                .send_async(
                    &cx,
                    &response(2, json!({"resultType":"complete","content":[]})),
                )
                .await
                .unwrap();
            request(
                &other_proxy,
                &ctx,
                "tools/call",
                json!({"name":"independent"}),
            )
            .await;
            receive(&cx, &mut other_peer, "tools/call", Some(2)).await;
            backend.close(&cx).await.unwrap();
            backend.close(&cx).await.unwrap();
            assert!(
                peer.recv_async(&cx).await.is_err(),
                "no queued or new request was sent"
            );
            other.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_cancelled_close_wait_keeps_admission_stopped_until_retry() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 102);
            let mut active = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"silent"}),
            ));
            pending(active.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            assert_eq!(
                backend.close(&cancelled).await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(
                active.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(control.params.unwrap()["requestId"], 2);
            assert!(
                !OwnedMutexGuard::lock(backend.client.clone(), &cx)
                    .await
                    .unwrap()
                    .is_closed()
            );
            assert!(backend.ensure_open().is_err());
            backend.close(&cx).await.unwrap();
            assert!(peer.recv_async(&cx).await.is_err());
        });
    }

    #[test]
    fn native_memory_close_stops_catalog_waiters_and_prepared_openings() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let mut backend = ProxyMemoryClient::new(client).unwrap();
            let prepared = backend
                .prepare_native_memory_catalog_listener(catalog_filter())
                .unwrap()
                .unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 103);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            let token = McpRequestCancellation::new();
            assert!(matches!(
                listener.next_async(&cx, &token).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            let mut waiting = Box::pin(listener.next_async(&cx, &token));
            pending(waiting.as_mut()).await;
            let mut closing = Box::pin(backend.close(&cx));
            pending(closing.as_mut()).await;
            assert_eq!(
                waiting.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert!(!token.is_cancel_requested());
            assert!(!ctx.request_cancellation().is_cancel_requested());
            closing.await.unwrap();
            assert!(
                matches!(prepared.open(&ctx).await, Err(error) if error.code == McpErrorCode::InvalidRequest)
            );
            let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(control.params.unwrap()["requestId"], 2);
            assert!(peer.recv_async(&cx).await.is_err());
        });
    }

    #[test]
    fn native_memory_catalog_listener_preserves_metadata_and_relays_typed_events() {
        run(|cx| async move {
            let (client, mut peer) =
                connected(&cx, json!({"tools":{},"resources":{},"logging":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let sink = Arc::new(Notifications::default());
            let ctx = McpContext::new(cx.clone(), 81)
                .with_final_request_surface(true)
                .with_client_implementation(ClientImplementationInfo::new("downstream", "2"))
                .with_client_capabilities(ClientCapabilityInfo::new().with_roots(true).with_tasks())
                .with_min_log_level(Some(McpLogLevel::Info))
                .with_log_sender(sink.clone())
                .with_progress_reporter(ProgressReporter::with_marker(
                    json!("original-request"),
                    sink.clone(),
                ));
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let sent = receive(&cx, &mut peer, "subscriptions/listen", Some(2))
                .await
                .params
                .unwrap();
            let metadata = &sent["_meta"];
            assert_eq!(sent["notifications"], json!(catalog_filter()));
            assert_eq!(
                metadata["io.modelcontextprotocol/clientInfo"]["name"],
                "downstream"
            );
            assert_eq!(
                metadata["io.modelcontextprotocol/clientCapabilities"]["roots"]["listChanged"],
                true
            );
            assert!(
                metadata["io.modelcontextprotocol/clientCapabilities"]
                    .get("extensions")
                    .is_none()
            );
            assert!(metadata.get("progressToken").is_none());
            assert!(metadata.get(FINAL_LOG_LEVEL_META_KEY).is_none());
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            let ProxyCatalogListenerEvent::Acknowledged(accepted) =
                listener.next_async(&cx, &cancellation).await.unwrap()
            else {
                panic!("native listener acknowledgement");
            };
            assert_eq!(accepted, catalog_filter());
            for message in [
                JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/message",
                    Some(json!({"level":"info","data":{"unrelated":true}})),
                )),
                JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/progress",
                    Some(json!({"progressToken":"original-request","progress":1})),
                )),
                catalog_notification(
                    "notifications/tools/list_changed",
                    2,
                    json!({"peerExtra":{"revision":9}}),
                ),
                catalog_notification(
                    "notifications/resources/updated",
                    2,
                    json!({"uri":"memory://item"}),
                ),
            ] {
                peer.send_async(&cx, &message).await.unwrap();
            }
            let ProxyCatalogListenerEvent::Notification(event) =
                listener.next_async(&cx, &cancellation).await.unwrap()
            else {
                panic!("catalog notification");
            };
            assert_eq!(event.method(), "notifications/tools/list_changed");
            assert_eq!(
                event.encode().unwrap().params.unwrap()["peerExtra"]["revision"],
                9
            );
            let ProxyCatalogListenerEvent::Notification(event) =
                listener.next_async(&cx, &cancellation).await.unwrap()
            else {
                panic!("resource notification");
            };
            assert_eq!(event.method(), "notifications/resources/updated");
            assert_eq!(
                event.encode().unwrap().params.unwrap()["uri"],
                "memory://item"
            );
            assert!(sink.logs.lock().unwrap().is_empty());
            assert!(sink.progress.lock().unwrap().is_empty());
            finish_proxy_catalog_listener(listener.as_mut()).await;
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_catalog_listener_rejects_task_filters_without_io() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 82);
            for key in ["taskIds", "com.example/notifications"] {
                let mut filter = catalog_filter();
                filter
                    .additional
                    .insert(key.to_owned(), json!(["unrelated"]));
                let error = match proxy.open_catalog_listener_async(&ctx, filter).await {
                    Ok(_) => panic!("extension filter must not enter a core listener"),
                    Err(error) => error,
                };
                assert_eq!(error.code, McpErrorCode::InvalidParams);
            }
            let client = OwnedMutexGuard::lock(backend.client.clone(), &cx)
                .await
                .unwrap();
            assert!(!client.has_pending_protocol_work());
            assert!(!client.is_closed());
            drop(client);
            peer.send_async(
                &cx,
                &response(2, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            request(
                &proxy,
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            // The next wire frame and request ID prove neither refused filter
            // allocated an execution or queued a cancellation control.
            receive(&cx, &mut peer, "tools/call", Some(2)).await;
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_catalog_listener_cancel_does_not_cancel_sibling_or_core_request() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 83);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            assert!(matches!(
                listener.next_async(&cx, &cancellation).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            let mut sibling = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let sibling_cancellation = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(3))
                .await
                .unwrap();
            assert!(matches!(
                sibling
                    .next_async(&cx, &sibling_cancellation)
                    .await
                    .unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;
            let mut waiting = Box::pin(listener.next_async(&cx, &cancellation));
            pending(waiting.as_mut()).await;
            cancellation.cancel();
            assert_eq!(
                waiting.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            finish_proxy_catalog_listener(listener.as_mut()).await;
            finish_proxy_catalog_listener(listener.as_mut()).await;
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);

            peer.send_async(
                &cx,
                &response(4, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            request(
                &proxy,
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            receive(&cx, &mut peer, "tools/call", Some(4)).await;
            peer.send_async(
                &cx,
                &catalog_notification(
                    "notifications/resources/updated",
                    3,
                    json!({"uri":"memory://item"}),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(
                sibling
                    .next_async(&cx, &sibling_cancellation)
                    .await
                    .unwrap(),
                ProxyCatalogListenerEvent::Notification(ServerNotification::ResourceUpdated(_))
            ));
            peer.send_async(
                &cx,
                &response(
                    3,
                    json!({"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":3}}),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(
                sibling
                    .next_async(&cx, &sibling_cancellation)
                    .await
                    .unwrap(),
                ProxyCatalogListenerEvent::Terminal
            ));
            finish_proxy_catalog_listener(sibling.as_mut()).await;
            assert!(!sibling_cancellation.is_cancel_requested());
            assert!(ctx.ensure_live().is_ok());
            assert!(
                !OwnedMutexGuard::lock(backend.client.clone(), &cx)
                    .await
                    .unwrap()
                    .is_closed()
            );
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_proxy_excludes_queued_logs_across_a_listener_event() {
        run(|cx| async move {
            let (client, mut peer) =
                connected(&cx, json!({"tools":{},"resources":{},"logging":{}})).await;
            let proxy = ProxyClient::from_memory(client, 0).unwrap();
            let listener_ctx = McpContext::new(cx.clone(), 88);
            let mut listener = proxy
                .open_catalog_listener_async(&listener_ctx, catalog_filter())
                .await
                .unwrap();
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            let log = |level: &str, data: &str| {
                JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/message",
                    Some(json!({"level":level,"data":data})),
                ))
            };
            // The listener takes the middle frame outside ordinary routing.
            // Counting only logs would also withhold the first live message.
            for frame in [
                log("info", "earlier"),
                catalog_acknowledgement(2),
                log("invalid", "stale"),
            ] {
                peer.send_async(&cx, &frame).await.unwrap();
            }
            let sink = Arc::new(Notifications::default());
            let ctx = McpContext::new(cx.clone(), 89)
                .with_final_request_surface(true)
                .with_min_log_level(Some(McpLogLevel::Info))
                .with_log_sender(sink.clone());
            let mut call = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            ));
            pending(call.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(3)).await;
            assert!(sink.logs.lock().unwrap().is_empty());
            let live = McpRequestCancellation::new();
            assert!(matches!(
                listener.next_async(&cx, &live).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            peer.send_async(&cx, &log("info", "current")).await.unwrap();
            pending(call.as_mut()).await;
            assert_eq!(*sink.logs.lock().unwrap(), [json!("current")]);
            peer.send_async(
                &cx,
                &response(3, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            assert!(call.await.unwrap().is_some());
            finish_proxy_catalog_listener(listener.as_mut()).await;
        });
    }

    #[test]
    fn native_memory_buffered_listener_wait_yields_to_busy_driver() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 92);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            let mut core = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"slow","arguments":{}}),
            ));
            pending(core.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(3)).await;
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            for revision in [7, 8] {
                let notice = catalog_notification(
                    "notifications/tools/list_changed",
                    2,
                    json!({"peerExtra":{"revision":revision}}),
                );
                peer.send_async(&cx, &notice).await.unwrap();
            }
            pending(core.as_mut()).await;
            let live = McpRequestCancellation::new();
            let mut waiting = listener.next_async(&cx, &live);
            pending(waiting.as_mut()).await;
            drop(waiting);
            assert!(matches!(
                listener.next_async(&cx, &live).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(accepted) if accepted == catalog_filter()
            ));
            for revision in [7, 8] {
                let mut next = listener.next_async(&cx, &live);
                pending(next.as_mut()).await;
                let ProxyCatalogListenerEvent::Notification(update) = next.await.unwrap() else {
                    panic!("missing buffered update");
                };
                let params = update.encode().unwrap().params.unwrap();
                assert_eq!(params["peerExtra"]["revision"], revision);
                assert!(backend.client.try_lock_owned().is_err());
            }
            peer.send_async(
                &cx,
                &response(3, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            assert!(core.await.unwrap().is_some());
            finish_proxy_catalog_listener(listener.as_mut()).await;
            let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(control.params.unwrap()["requestId"], 2);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_catalog_events_progress_while_core_response_is_pending() {
        run(|cx| async move {
            let (client, mut peer) =
                connected(&cx, json!({"tools":{},"resources":{},"logging":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let listener_ctx = McpContext::new(cx.clone(), 88);
            let mut listener = proxy
                .open_catalog_listener_async(&listener_ctx, catalog_filter())
                .await
                .unwrap();
            let live = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            assert!(matches!(
                listener.next_async(&cx, &live).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;

            let sink = Arc::new(Notifications::default());
            let ctx = McpContext::new(cx.clone(), 89)
                .with_final_request_surface(true)
                .with_min_log_level(Some(McpLogLevel::Info))
                .with_log_sender(sink.clone());
            let mut core = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"slow","arguments":{}}),
            ));
            pending(core.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(3)).await;
            let mut waiting = Box::pin(listener.next_async(&cx, &live));
            pending(waiting.as_mut()).await;
            peer.send_async(
                &cx,
                &serde_json::from_value(json!({
                    "jsonrpc":"2.0", "method":"notifications/message",
                    "params":{"level":"info","data":{"stage":"still running"}},
                }))
                .unwrap(),
            )
            .await
            .unwrap();
            peer.send_async(
                &cx,
                &catalog_notification("notifications/tools/list_changed", 2, json!({})),
            )
            .await
            .unwrap();
            pending(core.as_mut()).await;
            assert!(backend.client.try_lock_owned().is_err());
            assert!(matches!(
                waiting.await.unwrap(),
                ProxyCatalogListenerEvent::Notification(ServerNotification::ToolsListChanged(_))
            ));
            assert_eq!(
                *sink.logs.lock().unwrap(),
                vec![json!({"stage":"still running"})],
                "only the core request consumes identifier-free logs",
            );
            // The event crossed the gateway before the peer supplied this
            // unrelated result; observing it did not release core custody.
            pending(core.as_mut()).await;
            peer.send_async(
                &cx,
                &response(3, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            assert!(core.await.unwrap().is_some());
            finish_proxy_catalog_listener(listener.as_mut()).await;
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_catalog_cancelled_queue_waiter_does_not_deliver_or_cancel_siblings() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 90);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let cancelled = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            assert!(matches!(
                listener.next_async(&cx, &cancelled).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            let mut sibling = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let live = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(3))
                .await
                .unwrap();
            assert!(matches!(
                sibling.next_async(&cx, &live).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;

            let mut core = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"slow","arguments":{}}),
            ));
            pending(core.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(4)).await;
            let mut waiting = Box::pin(listener.next_async(&cx, &cancelled));
            pending(waiting.as_mut()).await;
            peer.send_async(
                &cx,
                &catalog_notification("notifications/tools/list_changed", 2, json!({})),
            )
            .await
            .unwrap();
            pending(core.as_mut()).await;
            cancelled.cancel();
            assert_eq!(
                waiting.await.unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            finish_proxy_catalog_listener(listener.as_mut()).await;
            pending(core.as_mut()).await;
            let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(control.params.unwrap()["requestId"], 2);

            let mut sibling_wait = Box::pin(sibling.next_async(&cx, &live));
            pending(sibling_wait.as_mut()).await;
            peer.send_async(
                &cx,
                &catalog_notification(
                    "notifications/resources/updated",
                    3,
                    json!({"uri":"memory://item"}),
                ),
            )
            .await
            .unwrap();
            pending(core.as_mut()).await;
            assert!(matches!(
                sibling_wait.await.unwrap(),
                ProxyCatalogListenerEvent::Notification(ServerNotification::ResourceUpdated(_))
            ));
            assert!(!live.is_cancel_requested());
            assert!(ctx.ensure_live().is_ok());
            peer.send_async(
                &cx,
                &response(4, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            assert!(core.await.unwrap().is_some());
            peer.send_async(
                &cx,
                &response(5, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            request(
                &proxy,
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            receive(&cx, &mut peer, "tools/call", Some(5)).await;
            finish_proxy_catalog_listener(sibling.as_mut()).await;
            let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(control.params.unwrap()["requestId"], 3);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_dropped_listener_wait_preserves_event_during_cleanup() {
        run(|cx| async move {
            for terminal in [false, true] {
                for retry in [false, true] {
                    let (transport, mut peer) = create_memory_transport_pair_with_capacity(2);
                    let capabilities = json!({"tools":{},"resources":{}});
                    peer.send_async(&cx, &response(1, discovery(capabilities)))
                        .await
                        .unwrap();
                    let client =
                        MemoryClient::connect(&cx, transport, info(), ClientCapabilities::default())
                            .await
                            .unwrap();
                    receive(&cx, &mut peer, "server/discover", Some(1)).await;
                    let backend = ProxyMemoryClient::new(client).unwrap();
                    let proxy = ProxyClient::from_backend(backend.clone());
                    let ctx = McpContext::new(cx.clone(), 91);
                    let live = McpRequestCancellation::new();
                    let mut listener = proxy
                        .open_catalog_listener_async(&ctx, catalog_filter())
                        .await
                        .unwrap();
                    peer.send_async(&cx, &catalog_acknowledgement(2))
                        .await
                        .unwrap();
                    assert!(matches!(
                        listener.next_async(&cx, &live).await.unwrap(),
                        ProxyCatalogListenerEvent::Acknowledged(_)
                    ));
                    // Both listen requests still occupy the outbound channel.
                    let mut sibling = proxy
                        .open_catalog_listener_async(&ctx, catalog_filter())
                        .await
                        .unwrap();
                    let mut waiting = listener.next_async(&cx, &live);
                    pending(waiting.as_mut()).await;
                    assert!(backend.client.try_lock_owned().is_err());
                    finish_proxy_catalog_listener(sibling.as_mut()).await;
                    let end = response(
                        2,
                        json!({"resultType":"complete",
                            "_meta":{"io.modelcontextprotocol/subscriptionId":2}}),
                    );
                    let notice = catalog_notification(
                        "notifications/resources/updated",
                        2,
                        json!({"uri":"memory://item"}),
                    );
                    peer.send_async(&cx, if terminal { &end } else { &notice })
                        .await
                        .unwrap();
                    pending(waiting.as_mut()).await;
                    let waiting = if retry {
                        drop(waiting);
                        listener.next_async(&cx, &live)
                    } else {
                        waiting
                    };
                    receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
                    receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;
                    let event = waiting.await.unwrap();
                    let control = receive(&cx, &mut peer, "notifications/cancelled", None).await;
                    assert_eq!(control.params.unwrap()["requestId"], 3);
                    if terminal {
                        assert!(matches!(event, ProxyCatalogListenerEvent::Terminal));
                    } else {
                        let ProxyCatalogListenerEvent::Notification(update) = event else {
                            panic!("missing update after sibling cleanup");
                        };
                        assert_eq!(update.method(), "notifications/resources/updated");
                        let params = update.encode().unwrap().params.unwrap();
                        assert_eq!(params["uri"], "memory://item");
                        peer.send_async(&cx, &end).await.unwrap();
                        assert!(matches!(
                            listener.next_async(&cx, &live).await.unwrap(),
                            ProxyCatalogListenerEvent::Terminal
                        ));
                    }
                    assert!(!live.is_cancel_requested());
                    backend.close(&cx).await.unwrap();
                }
            }
        });
    }

    #[test]
    fn native_memory_catalog_listener_retirement_flushes_during_sibling_receive() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 87);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            assert!(matches!(
                listener.next_async(&cx, &cancellation).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;
            let mut sibling = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let sibling_cancellation = McpRequestCancellation::new();
            peer.send_async(&cx, &catalog_acknowledgement(3))
                .await
                .unwrap();
            assert!(matches!(
                sibling
                    .next_async(&cx, &sibling_cancellation)
                    .await
                    .unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(3)).await;

            let mut receiving = Box::pin(sibling.next_async(&cx, &sibling_cancellation));
            pending(receiving.as_mut()).await;
            assert!(backend.client.try_lock_owned().is_err());
            finish_proxy_catalog_listener(listener.as_mut()).await;
            drop(listener);
            peer.send_async(
                &cx,
                &catalog_notification(
                    "notifications/resources/updated",
                    3,
                    json!({"uri":"memory://item"}),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(
                receiving.await.unwrap(),
                ProxyCatalogListenerEvent::Notification(ServerNotification::ResourceUpdated(_))
            ));
            // No later listener poll, core call or close drives this control.
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);
            assert!(!sibling_cancellation.is_cancel_requested());
            assert!(ctx.ensure_live().is_ok());
            assert!(
                !OwnedMutexGuard::lock(backend.client.clone(), &cx)
                    .await
                    .unwrap()
                    .is_closed()
            );
            finish_proxy_catalog_listener(sibling.as_mut()).await;
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 3);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_memory_catalog_listener_retirement_flushes_after_busy_core_turn() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{},"resources":{}})).await;
            let backend = ProxyMemoryClient::new(client).unwrap();
            let proxy = ProxyClient::from_backend(backend.clone());
            let ctx = McpContext::new(cx.clone(), 85);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            peer.send_async(&cx, &catalog_acknowledgement(2))
                .await
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            assert!(matches!(
                listener.next_async(&cx, &cancellation).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;

            let mut core = Box::pin(proxy.try_custom_async_request(
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            ));
            pending(core.as_mut()).await;
            receive(&cx, &mut peer, "tools/call", Some(3)).await;
            assert!(backend.client.try_lock_owned().is_err());
            // Retiring a listener must not await a sibling's response or close
            // its physical connection just to obtain receive custody.
            finish_proxy_catalog_listener(listener.as_mut()).await;
            drop(listener);
            peer.send_async(
                &cx,
                &response(3, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            assert!(core.await.unwrap().is_some());
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled", None).await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);
            assert!(ctx.ensure_live().is_ok());

            peer.send_async(
                &cx,
                &response(4, json!({"resultType":"complete","content":[]})),
            )
            .await
            .unwrap();
            request(
                &proxy,
                &ctx,
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            // No duplicate cancellation remains ahead of the next request.
            receive(&cx, &mut peer, "tools/call", Some(4)).await;
            backend.close(&cx).await.unwrap();
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn native_memory_catalog_listener_retirement_flushes_after_busy_task_creation() {
        run(|cx| async move {
            for fail_cleanup in [false, true] {
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(16);
                peer.send_async(
                    &cx,
                    &response(
                        1,
                        discovery(json!({
                            "tools":{}, "resources":{},
                            "extensions":{(fastmcp_protocol::TASKS_EXTENSION):{}}
                        })),
                    ),
                )
                .await
                .unwrap();
                let client = MemoryClient::builder(info())
                    .with_tasks()
                    .connect(&cx, transport)
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "server/discover", Some(1)).await;
                let mut backend = ProxyMemoryClient::new(client).unwrap();
                let proxy = ProxyClient::from_backend(backend.clone());
                let ctx = McpContext::new(cx.clone(), 86)
                    .with_client_capabilities(ClientCapabilityInfo::new().with_tasks());
                let mut listener = proxy
                    .open_catalog_listener_async(&ctx, catalog_filter())
                    .await
                    .unwrap();
                peer.send_async(&cx, &catalog_acknowledgement(2))
                    .await
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                assert!(matches!(
                    listener.next_async(&cx, &cancellation).await.unwrap(),
                    ProxyCatalogListenerEvent::Acknowledged(_)
                ));
                receive(&cx, &mut peer, "subscriptions/listen", Some(2)).await;

                let prepared = backend
                    .start_final_task_request(crate::proxy::ProxyFinalTaskOperation::CallTool {
                        name: "task-tool".to_owned(),
                        arguments: json!({}),
                    })
                    .unwrap()
                    .unwrap();
                let mut on_progress = |_progress: FinalProgressNotificationParams| {};
                let mut creation = Box::pin(prepared.execute(&ctx, &mut on_progress));
                pending(creation.as_mut()).await;
                let sent = receive(&cx, &mut peer, "tools/call", Some(3)).await;
                assert_eq!(
                    sent.params.unwrap()["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"],
                    json!({(fastmcp_protocol::TASKS_EXTENSION):{}})
                );
                assert!(backend.client.try_lock_owned().is_err());
                finish_proxy_catalog_listener(listener.as_mut()).await;
                drop(listener);
                peer.send_async(
                    &cx,
                    &response(
                        3,
                        json!({
                            "resultType":"task", "taskId":"retained-task", "status":"working",
                            "createdAt":"2026-11-20T00:00:00Z",
                            "lastUpdatedAt":"2026-11-20T00:00:00Z", "ttlMs":1000
                        }),
                    ),
                )
                .await
                .unwrap();
                // The receipt is already queued. Closing the peer's receive
                // direction makes only the subsequent control flush fail.
                let mut peer = if fail_cleanup {
                    drop(peer);
                    None
                } else {
                    Some(peer)
                };
                let crate::proxy::ProxyFinalTaskResponse::CallTool(
                    fastmcp_client::FinalToolCallOutcome::Task(created),
                ) = creation.await.unwrap()
                else {
                    panic!("cleanup must preserve the committed Task receipt");
                };
                assert_eq!(created.task.base().task_id.as_str(), "retained-task");
                assert!(ctx.ensure_live().is_ok());
                assert_eq!(
                    OwnedMutexGuard::lock(backend.client.clone(), &cx)
                        .await
                        .unwrap()
                        .is_closed(),
                    fail_cleanup
                );
                if let Some(peer) = peer.as_mut() {
                    let cancelled = receive(&cx, peer, "notifications/cancelled", None).await;
                    assert_eq!(cancelled.params.unwrap()["requestId"], 2);
                    peer.send_async(
                        &cx,
                        &response(4, json!({"resultType":"complete","content":[]})),
                    )
                    .await
                    .unwrap();
                    request(
                        &proxy,
                        &ctx,
                        "tools/call",
                        json!({"name":"echo","arguments":{}}),
                    )
                    .await;
                    receive(&cx, peer, "tools/call", Some(4)).await;
                }
                backend.close(&cx).await.unwrap();
            }
        });
    }

    #[test]
    fn native_memory_transfer_rejects_closed_requests_subscriptions_and_deferred_cleanup() {
        run(|cx| async move {
            let (mut client, _peer) = connected(&cx, json!({"tools":{}})).await;
            client.close(&cx).unwrap();
            assert!(ProxyMemoryClient::new(client).is_err());

            let (mut client, _peer) = connected(&cx, json!({"tools":{}})).await;
            let request = client
                .execute_core(&cx, &McpRequestCancellation::new(), "tools/list", json!({}))
                .await
                .unwrap();
            assert!(ProxyMemoryClient::new(client).is_err());
            drop(request);

            let (mut client, _peer) = connected(&cx, json!({"tools":{}})).await;
            let request = client
                .execute_core(&cx, &McpRequestCancellation::new(), "tools/list", json!({}))
                .await
                .unwrap();
            drop(request);
            assert!(client.has_pending_protocol_work());
            assert!(ProxyMemoryClient::new(client).is_err());

            let (mut client, _peer) = connected(&cx, json!({"tools":{}})).await;
            let subscription = client
                .subscribe(
                    &cx,
                    &McpRequestCancellation::new(),
                    SubscriptionFilter {
                        tools_list_changed: Some(true),
                        ..SubscriptionFilter::default()
                    },
                )
                .await
                .unwrap();
            assert!(ProxyMemoryClient::new(client).is_err());
            drop(subscription);
        });
    }

    // Release each batch only once its outbound request line is complete.
    // One batch may contain multiple frames from the same physical read.
    #[derive(Default)]
    struct PeerBytes {
        output: Vec<u8>,
        input: std::collections::VecDeque<u8>,
        reader: Option<std::task::Waker>,
        lines_written: usize,
        pause_flush: Option<usize>,
        flush_waiter: Option<std::task::Waker>,
        fail_flush: Option<usize>,
    }

    fn resume_flush(peer: &StdMutex<PeerBytes>, next_pause: Option<usize>) {
        let mut state = peer.lock().unwrap();
        assert_eq!(state.pause_flush, Some(state.lines_written));
        state.pause_flush = next_pause;
        let waker = state.flush_waiter.take().expect("flush must be parked");
        drop(state);
        waker.wake();
    }

    impl PeerBytes {
        fn requests(&self) -> Vec<JsonRpcRequest> {
            std::str::from_utf8(&self.output)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    struct BytesReader(Arc<StdMutex<PeerBytes>>);
    struct BytesWriter {
        peer: Arc<StdMutex<PeerBytes>>,
        batches: std::array::IntoIter<String, 2>,
    }

    impl AsyncRead for BytesReader {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let mut peer = self.0.lock().unwrap();
            if peer.input.is_empty() && buffer.remaining() > 0 {
                peer.reader = Some(task.waker().clone());
                return Poll::Pending;
            }
            let count = buffer.remaining().min(peer.input.len());
            buffer.put_slice(&peer.input.make_contiguous()[..count]);
            peer.input.drain(..count);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for BytesWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let writer = self.get_mut();
            let mut peer = writer.peer.lock().unwrap();
            peer.output.extend_from_slice(bytes);
            for &byte in bytes {
                if byte == b'\n' {
                    peer.lines_written += 1;
                    if let Some(batch) = writer.batches.next() {
                        peer.input.extend(batch.into_bytes());
                    }
                }
            }
            let reader = peer.reader.take();
            drop(peer);
            if let Some(reader) = reader {
                reader.wake();
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let mut peer = self.peer.lock().unwrap();
            if peer.pause_flush == Some(peer.lines_written) {
                peer.flush_waiter = Some(task.waker().clone());
                return Poll::Pending;
            }
            if peer.fail_flush == Some(peer.lines_written) {
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn native_async_stdio_proxy_uses_actual_transport_and_no_private_runtime() {
        run(|cx| async move {
            // A premature, well-formed reply for the next ID must not win.
            let discovery_batch = format!(
                "{}\n{}\n",
                serde_json::to_string(&response(1, discovery(json!({"tools":{}})))).unwrap(),
                serde_json::to_string(&response(
                    2,
                    json!({"resultType":"complete","content":[{"type":"text","text":"stale"}]})
                ))
                .unwrap(),
            );
            let call_batch = format!(
                "{}\n",
                serde_json::to_string(&response(
                    2,
                    json!({"resultType":"complete","content":[{"type":"text","text":"native"}]})
                ))
                .unwrap(),
            );
            let peer = Arc::new(StdMutex::new(PeerBytes::default()));
            let client = fastmcp_client::AsyncStdioClient::connect_stdio_io(
                &cx,
                BytesReader(Arc::clone(&peer)),
                BytesWriter {
                    peer: Arc::clone(&peer),
                    batches: [discovery_batch, call_batch].into_iter(),
                },
                info(),
                ClientCapabilities::default(),
            )
            .await
            .unwrap();
            let proxy = ProxyClient::from_async_stdio(client, 29).unwrap();
            assert_eq!(
                proxy.upstream_binding().unwrap().adapter(),
                ProxyUpstreamAdapter::ModernAsyncStdio
            );
            let result = request(
                &proxy,
                &McpContext::new(cx.clone(), 14),
                "tools/call",
                json!({"name":"echo","arguments":{}}),
            )
            .await;
            let encoded = result.encode().unwrap();
            assert!(encoded.contains("native"));
            assert!(!encoded.contains("stale"));
            let messages = peer.lock().unwrap().requests();
            assert_eq!(messages.len(), 2);
            assert_eq!(messages[0].method, "server/discover");
            assert_eq!(messages[1].method, "tools/call");
        });
    }

    #[test]
    fn native_async_stdio_proxy_rejects_only_current_malformed_logs() {
        run(|cx| async move {
            let log = |level: &str, data: &str| {
                format!(
                    "{}\n",
                    json!({
                        "jsonrpc":"2.0", "method":"notifications/message",
                        "params":{"level":level,"data":data},
                    }),
                )
            };
            let invalid = log("invalid", "malformed");
            // Move only the malformed frame between discovery read-ahead,
            // unread input and the response to the new request.
            for (before, unread, after) in [
                (invalid.as_str(), "", ""),
                ("", invalid.as_str(), ""),
                ("", "", invalid.as_str()),
            ] {
                let capabilities = json!({"tools":{},"logging":{}});
                let discovery_batch = format!(
                    "{}\n{}{before}",
                    serde_json::to_string(&response(1, discovery(capabilities))).unwrap(),
                    log("info", "earlier"),
                );
                let complete = json!({"resultType":"complete","content":[]});
                let call_batch = format!(
                    "{}{after}{}\n",
                    log("info", "current"),
                    serde_json::to_string(&response(2, complete)).unwrap(),
                );
                let peer = Arc::new(StdMutex::new(PeerBytes::default()));
                let client = fastmcp_client::AsyncStdioClient::connect_stdio_io(
                    &cx,
                    BytesReader(Arc::clone(&peer)),
                    BytesWriter {
                        peer: Arc::clone(&peer),
                        batches: [discovery_batch, call_batch].into_iter(),
                    },
                    info(),
                    ClientCapabilities::default(),
                )
                .await
                .unwrap();
                assert!(peer.lock().unwrap().input.is_empty());
                {
                    let mut wire = peer.lock().unwrap();
                    wire.input.extend(log("info", "queued").bytes());
                    wire.input.extend(unread.bytes());
                }
                let proxy = ProxyClient::from_async_stdio(client, 29).unwrap();
                let sink = Arc::new(Notifications::default());
                let ctx = McpContext::new(cx.clone(), 14)
                    .with_final_request_surface(true)
                    .with_min_log_level(Some(McpLogLevel::Info))
                    .with_log_sender(sink.clone());
                let result = proxy
                    .try_custom_async_request(
                        &ctx,
                        "tools/call",
                        json!({"name":"echo","arguments":{}}),
                    )
                    .await;
                assert_eq!(*sink.logs.lock().unwrap(), [json!("current")]);
                if !after.is_empty() {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InvalidRequest);
                    assert_eq!(
                        error.message,
                        "Proxy memory upstream returned an invalid log notification"
                    );
                } else {
                    assert!(matches!(
                        result.unwrap(),
                        Some(CoreResult::Final(FinalCoreResult::ToolsCall { .. }))
                    ));
                }
            }
        });
    }

    async fn parked_listener_peer(
        cx: &Cx,
        peer: &Arc<StdMutex<PeerBytes>>,
    ) -> (
        ProxyMemoryClient,
        ProxyClient,
        Box<dyn crate::proxy::ProxyCatalogListener>,
    ) {
        let capabilities = json!({"tools":{},"resources":{}});
        let builder = MemoryClient::builder(info());
        #[cfg(feature = "tasks")]
        let (builder, capabilities) = {
            let mut capabilities = capabilities;
            capabilities["extensions"] = json!({(fastmcp_protocol::TASKS_EXTENSION):{}});
            (builder.with_tasks(), capabilities)
        };
        let batches = [
            response(1, discovery(capabilities)),
            catalog_acknowledgement(2),
        ]
        .map(|frame| format!("{}\n", serde_json::to_string(&frame).unwrap()));
        let client = builder
            .connect_stdio_io(
                cx,
                BytesReader(Arc::clone(peer)),
                BytesWriter {
                    peer: Arc::clone(peer),
                    batches: batches.into_iter(),
                },
            )
            .await
            .unwrap();
        let backend = ProxyMemoryClient::new(client).unwrap();
        let proxy = ProxyClient::from_backend(backend.clone());
        let ctx = McpContext::new(cx.clone(), 93);
        let mut first = proxy
            .open_catalog_listener_async(&ctx, catalog_filter())
            .await
            .unwrap();
        assert!(matches!(
            first.next_async(cx, &McpRequestCancellation::new()).await,
            Ok(ProxyCatalogListenerEvent::Acknowledged(accepted)) if accepted == catalog_filter()
        ));
        peer.lock().unwrap().pause_flush = Some(3);
        (backend, proxy, first)
    }

    fn assert_listener_wire(peer: &StdMutex<PeerBytes>, cancelled: &[i64]) {
        let frames = peer.lock().unwrap().requests();
        assert_eq!(frames.len(), 3 + cancelled.len());
        assert_eq!(frames[0].method, "server/discover");
        for (frame, id) in frames[1..3].iter().zip([2, 3]) {
            assert_eq!(frame.method, "subscriptions/listen");
            assert_eq!(frame.id, Some(RequestId::Number(id)));
        }
        for (frame, &id) in frames[3..].iter().zip(cancelled) {
            assert_eq!(frame.method, "notifications/cancelled");
            assert_eq!(frame.id, None);
            assert_eq!(frame.params.as_ref().unwrap()["requestId"], id);
        }
    }

    #[test]
    fn native_stdio_core_rechecks_authority_during_sibling_cleanup() {
        run(|cx| async move {
            for (revoke, close) in [(false, false), (true, false), (false, true)] {
                let peer = Arc::new(StdMutex::new(PeerBytes::default()));
                let (backend, proxy, mut first) = parked_listener_peer(&cx, &peer).await;
                let retired = McpRequestCancellation::new();
                let caller = fastmcp_core::AuthContext::with_subject("caller")
                    .with_verification_cancellation(retired.clone());
                let ctx = McpContext::new(cx.clone(), 105).with_auth(caller);
                let mut call = Box::pin(proxy.try_custom_async_request(
                    &ctx,
                    "tools/call",
                    json!({"name":"echo","arguments":{}}),
                ));
                pending(call.as_mut()).await;
                // Elect the ordinary result during the request flush. Only
                // the sibling control will still be pending at the next stop.
                let reply = response(3, json!({"resultType":"complete","content":[]}));
                let reader = {
                    let mut state = peer.lock().unwrap();
                    assert_eq!(state.lines_written, 3);
                    state.input.extend(serde_json::to_vec(&reply).unwrap());
                    state.input.push_back(b'\n');
                    state.reader.take()
                };
                if let Some(reader) = reader {
                    reader.wake();
                }
                pending(call.as_mut()).await;
                assert!(peer.lock().unwrap().input.is_empty());
                finish_proxy_catalog_listener(first.as_mut()).await;
                resume_flush(&peer, Some(4));
                pending(call.as_mut()).await;
                let frames = peer.lock().unwrap().requests();
                assert_eq!(frames.len(), 4);
                assert_eq!(frames[2].method, "tools/call");
                assert_eq!(frames[2].id, Some(RequestId::Number(3)));
                assert_eq!(frames[3].method, "notifications/cancelled");
                assert_eq!(frames[3].params.as_ref().unwrap()["requestId"], 2);
                if revoke {
                    assert!(retired.cancel());
                } else if close {
                    assert!(backend.stop.cancel());
                }
                resume_flush(&peer, None);
                let result = call.await;
                if revoke {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::ResourceForbidden);
                } else if close {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                } else {
                    assert_eq!(result.unwrap().unwrap().method(), "tools/call");
                }
                assert!(ctx.ensure_live().is_ok());
                assert_eq!(peer.lock().unwrap().lines_written, 4);
                backend.close(&cx).await.unwrap();
            }
        });
    }

    #[test]
    fn native_stdio_catalog_open_finishes_retired_sibling_before_return() {
        run(|cx| async move {
            for retire in [false, true] {
                let peer = Arc::new(StdMutex::new(PeerBytes::default()));
                let (backend, proxy, mut first) = parked_listener_peer(&cx, &peer).await;
                let ctx = McpContext::new(cx.clone(), 94);
                let mut opening =
                    Box::pin(proxy.open_catalog_listener_async(&ctx, catalog_filter()));
                pending(opening.as_mut()).await;
                assert!(backend.client.try_lock_owned().is_err());
                if retire {
                    finish_proxy_catalog_listener(first.as_mut()).await;
                }
                assert_listener_wire(&peer, &[]);
                resume_flush(&peer, None);
                let mut second = opening.await.unwrap();
                // Inspect the peer before any other client turn can help.
                assert_listener_wire(&peer, if retire { &[2] } else { &[] });
                finish_proxy_catalog_listener(second.as_mut()).await;
                finish_proxy_catalog_listener(first.as_mut()).await;
                assert_listener_wire(&peer, if retire { &[2, 3] } else { &[3, 2] });
                assert!(!backend.client.try_lock_owned().unwrap().is_closed());
                backend.close(&cx).await.unwrap();
            }
        });
    }

    #[test]
    fn native_stdio_catalog_open_rechecks_cancellation_during_sibling_cleanup() {
        run(|cx| async move {
            // Lines four and five cancel the retired sibling and opener.
            let cases = [
                (false, None),
                (true, None),
                (false, Some(4)),
                (false, Some(5)),
                (true, Some(5)),
            ];
            for (revoke, fail_at) in cases {
                let peer = Arc::new(StdMutex::new(PeerBytes::default()));
                let (backend, proxy, mut first) = parked_listener_peer(&cx, &peer).await;
                let retirement = McpRequestCancellation::new();
                let caller = fastmcp_core::AuthContext::with_subject("caller")
                    .with_verification_cancellation(retirement.clone());
                let ctx = McpContext::new(cx.clone(), 95).with_auth(caller);
                let mut opening =
                    Box::pin(proxy.open_catalog_listener_async(&ctx, catalog_filter()));
                pending(opening.as_mut()).await;
                finish_proxy_catalog_listener(first.as_mut()).await;
                resume_flush(&peer, Some(4));
                pending(opening.as_mut()).await;
                assert!(backend.client.try_lock_owned().is_err());
                assert_listener_wire(&peer, &[2]);
                if revoke {
                    assert!(retirement.cancel());
                } else {
                    assert!(ctx.request_cancellation().cancel());
                }
                peer.lock().unwrap().fail_flush = fail_at;
                resume_flush(&peer, None);
                let error = opening.await.err().expect("stopped opening cannot succeed");
                if revoke {
                    assert_eq!(error.code, McpErrorCode::ResourceForbidden);
                    assert!(!ctx.request_cancellation().is_cancel_requested());
                } else if fail_at.is_some() {
                    assert_eq!(error.code, McpErrorCode::InternalError);
                } else {
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                }
                assert_listener_wire(&peer, if fail_at == Some(4) { &[2] } else { &[2, 3] });
                let closed = backend.client.try_lock_owned().unwrap().is_closed();
                assert_eq!(closed, fail_at.is_some());
                if !closed {
                    let live = McpContext::new(cx.clone(), 97);
                    let mut next = proxy
                        .open_catalog_listener_async(&live, catalog_filter())
                        .await
                        .unwrap();
                    let frames = peer.lock().unwrap().requests();
                    assert_eq!(frames.len(), 6);
                    assert_eq!(frames[5].method, "subscriptions/listen");
                    assert_eq!(frames[5].id, Some(RequestId::Number(4)));
                    finish_proxy_catalog_listener(next.as_mut()).await;
                }
                backend.close(&cx).await.unwrap();
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn native_stdio_tasks_open_finishes_retired_catalog_before_return() {
        run(|cx| async move {
            let peer = Arc::new(StdMutex::new(PeerBytes::default()));
            let (backend, proxy, mut first) = parked_listener_peer(&cx, &peer).await;
            let mut filter = SubscriptionFilter::default();
            fastmcp_protocol::set_task_subscription_ids(
                &mut filter,
                vec![fastmcp_protocol::FinalTaskId::parse("upstream-only").unwrap()],
            )
            .unwrap();
            let ctx = McpContext::new(cx.clone(), 96);
            let mut opening = Box::pin(proxy.open_final_task_listener_async(&ctx, filter.clone()));
            pending(opening.as_mut()).await;
            finish_proxy_catalog_listener(first.as_mut()).await;
            assert_listener_wire(&peer, &[]);
            resume_flush(&peer, None);
            let mut listener = opening.await.unwrap();
            assert_listener_wire(&peer, &[2]);
            let frames = peer.lock().unwrap().requests();
            let params = frames[2].params.as_ref().unwrap();
            assert_eq!(params["notifications"], json!(filter));
            assert_eq!(
                params["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"],
                json!({(fastmcp_protocol::TASKS_EXTENSION):{}})
            );
            crate::proxy::finish_proxy_task_listener(listener.as_mut()).await;
            assert_listener_wire(&peer, &[2, 3]);
            backend.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn native_stdio_catalog_listener_relays_and_flushes_cancellation() {
        run(|cx| async move {
            let discovery_batch = format!(
                "{}\n",
                serde_json::to_string(&response(1, discovery(json!({"tools":{},"resources":{}})),))
                    .unwrap(),
            );
            let listener_batch = format!(
                "{}\n{}\n",
                serde_json::to_string(&catalog_acknowledgement(2)).unwrap(),
                serde_json::to_string(&catalog_notification(
                    "notifications/resources/updated",
                    2,
                    json!({"uri":"memory://item"}),
                ))
                .unwrap(),
            );
            let peer = Arc::new(StdMutex::new(PeerBytes::default()));
            let client = fastmcp_client::AsyncStdioClient::connect_stdio_io(
                &cx,
                BytesReader(Arc::clone(&peer)),
                BytesWriter {
                    peer: Arc::clone(&peer),
                    batches: [discovery_batch, listener_batch].into_iter(),
                },
                info(),
                ClientCapabilities::default(),
            )
            .await
            .unwrap();
            let proxy = ProxyClient::from_async_stdio(client, 29).unwrap();
            let ctx = McpContext::new(cx.clone(), 84);
            let mut listener = proxy
                .open_catalog_listener_async(&ctx, catalog_filter())
                .await
                .unwrap();
            let cancellation = McpRequestCancellation::new();
            assert!(matches!(
                listener.next_async(&cx, &cancellation).await.unwrap(),
                ProxyCatalogListenerEvent::Acknowledged(_)
            ));
            assert!(matches!(
                listener.next_async(&cx, &cancellation).await.unwrap(),
                ProxyCatalogListenerEvent::Notification(ServerNotification::ResourceUpdated(_))
            ));
            finish_proxy_catalog_listener(listener.as_mut()).await;
            let messages = peer.lock().unwrap().requests();
            assert_eq!(messages.len(), 3);
            assert_eq!(messages[0].method, "server/discover");
            assert_eq!(messages[1].method, "subscriptions/listen");
            assert_eq!(
                messages[1].params.as_ref().unwrap()["notifications"],
                json!(catalog_filter())
            );
            assert_eq!(messages[2].method, "notifications/cancelled");
            assert_eq!(messages[2].params.as_ref().unwrap()["requestId"], 2);
        });
    }

    #[test]
    fn native_memory_core_only_route_rejects_unnegotiated_task_receipts() {
        run(|cx| async move {
            let (client, mut peer) = connected(&cx, json!({"tools":{}})).await;
            let proxy = ProxyClient::from_memory(client, 0).unwrap();
            let result = json!({
                "resultType":"task",
                "taskId":"unnegotiated",
                "status":"working",
                "createdAt":"2026-11-20T00:00:00Z",
                "lastUpdatedAt":"2026-11-20T00:00:00Z",
                "ttlMs":1000
            });
            #[cfg(feature = "tasks")]
            let _: fastmcp_protocol::CreateTaskResult =
                serde_json::from_value(result.clone()).unwrap();
            peer.send_async(&cx, &response(2, result)).await.unwrap();
            let ctx = McpContext::new(cx.clone(), 15)
                .with_client_capabilities(ClientCapabilityInfo::new().with_tasks());
            assert!(
                proxy
                    .try_custom_async_request(
                        &ctx,
                        "tools/call",
                        json!({"name":"task-tool","arguments":{}}),
                    )
                    .await
                    .is_err()
            );
            let sent = receive(&cx, &mut peer, "tools/call", Some(2))
                .await
                .params
                .unwrap();
            assert!(
                sent["_meta"]["io.modelcontextprotocol/clientCapabilities"]
                    .get("extensions")
                    .is_none()
            );
        });
    }
}
