//! Caller-driven memory and asynchronous stdio upstreams for composed servers.
//!
//! One asynchronous mutex owns the receive driver. Route preparation only
//! clones that owner; I/O and cancellation cleanup run on the request's Cx.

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
use fastmcp_client::{MemoryClient, MemoryRequestEvent};
use fastmcp_core::{McpContext, McpError, McpErrorCode, McpRequestCancellation, McpResult};
use fastmcp_protocol::common_types::Implementation;
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::{
    ClientCapabilities, Content, CoreRequest, CoreResult, FINAL_LOG_LEVEL_META_KEY,
    FinalProgressNotificationParams, FinalRequestMeta, Prompt, PromptMessage, Resource,
    ResourceContent, ResourceTemplate, ServerDiscoverResult, ServerNotification, Tool,
};

use super::{
    ProgressCallback, ProxyAsyncRequest, ProxyBackend, ProxyPollTimer,
    await_proxy_request_or_cancellation, catalog_capability, discovery_supports_final_capability,
    discovery_supports_final_completion, inbound_client_capabilities,
    inbound_identity_implementation, inbound_logging_level, relay_upstream_log_message,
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
/// closes the transport; no detached owner remains. Dropping a Task listener
/// queues only its own cancellation for the next receive turn; the gateway's
/// async epilogue flushes it without cancelling sibling listeners. A cancelled
/// mutex waiter has no wire effects. Ordinary core requests never advertise
/// extensions. Tasks additionally
/// require the native client's explicit Tasks policy, admitted upstream discovery,
/// and the gateway's positive retention contract. Task listeners release receive
/// custody between bounded turns; unrelated extensions and catalog subscriptions
/// remain unavailable.
#[derive(Clone)]
pub struct ProxyMemoryClient {
    client: Arc<Mutex<MemoryClient>>,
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
            discovery,
            client_implementation,
            client_capabilities,
            instructions,
            #[cfg(feature = "tasks")]
            tasks_active,
        })
    }

    /// Closes both transport directions after any current receive turn retires.
    pub async fn close(&self, cx: &Cx) -> McpResult<()> {
        let mut client = OwnedMutexGuard::lock(Arc::clone(&self.client), cx)
            .await
            .map_err(memory_lock_error)?;
        client.close(cx)
    }

    fn request_metadata(&self, ctx: &McpContext) -> McpResult<FinalRequestMeta> {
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

impl Drop for MemoryTurn {
    fn drop(&mut self) {
        if !self.retired {
            let _ = self.client.close(&self.cx);
        }
    }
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

            let client = await_proxy_request_or_cancellation(ctx, async {
                OwnedMutexGuard::lock(Arc::clone(&self.backend.client), ctx.cx())
                    .await
                    .map_err(memory_lock_error)
            })
            .await?;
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
            let result = drive_native_request_with_priority(ctx, &cancellation, async {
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
                loop {
                    let mut log_error = None;
                    let event = turn.client.next_event_with_server_notifications(
                        ctx.cx(), &cancellation, &mut execution, &mut |notification| {
                            if notification.method != "notifications/message" || log_error.is_some() {
                                return;
                            }
                            match ServerNotification::decode(&notification) {
                                Ok(ServerNotification::Message(message)) => {
                                    relay_upstream_log_message(ctx, &message);
                                }
                                _ => {
                                    log_error = Some(McpError::invalid_request(
                                        "Proxy memory upstream returned an invalid log notification",
                                    ));
                                    cancellation.cancel();
                                }
                            }
                        },
                    ).await;
                    if let Some(error) = log_error {
                        return Err(error);
                    }
                    match event? {
                        Some(MemoryRequestEvent::Notification(notification)) => {
                            match ServerNotification::decode(&notification) {
                                Ok(ServerNotification::Progress(progress)) => on_progress(progress),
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
                turn.retired = true;
                return result;
            }
            // The execution has dropped before cleanup, so its cancellation is
            // already elected. A stopped caller's Cx is never replaced or widened.
            let cleanup = turn.client.flush_deferred_controls(ctx.cx()).await;
            turn.retired = cleanup.is_ok();
            match (result, cleanup) {
                (Err(error), Err(cleanup))
                    if error.code == McpErrorCode::RequestCancelled
                        && cleanup.code != McpErrorCode::RequestCancelled =>
                {
                    Err(cleanup)
                }
                (Err(error), _) => Err(error),
                (Ok(_), Err(error)) => Err(error),
                (Ok(result), Ok(())) => Ok(result),
            }
        })
    }
}

/// Signal the native driver's token without dropping the future that owns
/// its committed frame. Managed request deadlines retain their original cause.
#[cfg(feature = "tasks")]
async fn drive_native_request<T>(
    ctx: &McpContext,
    cancellation: &McpRequestCancellation,
    operation: impl Future<Output = McpResult<T>>,
) -> McpResult<T> {
    drive_native_request_with_priority(ctx, cancellation, operation, |_| false, None).await
}

async fn drive_native_request_with_priority<T>(
    ctx: &McpContext,
    cancellation: &McpRequestCancellation,
    operation: impl Future<Output = McpResult<T>>,
    keep_committed_result: impl Fn(&McpResult<T>) -> bool,
    additional_cancellation: Option<&McpRequestCancellation>,
) -> McpResult<T> {
    let mut operation = std::pin::pin!(operation);
    let request_cancellation = ctx.request_cancellation();
    let mut cancelled = std::pin::pin!(request_cancellation.cancelled());
    let mut additional_cancelled =
        additional_cancellation.map(|signal| Box::pin(signal.cancelled()));
    let mut timer = ProxyPollTimer::new(ctx.cx());
    let mut failure = None;
    std::future::poll_fn(|task_cx| {
        if failure.is_none()
            && (ctx.ensure_live().is_err()
                || cancelled.as_mut().poll(task_cx).is_ready()
                || additional_cancelled
                    .as_mut()
                    .is_some_and(|signal| signal.as_mut().poll(task_cx).is_ready()))
        {
            failure = Some(McpError::request_cancelled());
            cancellation.cancel();
        }
        if let Poll::Ready(result) = operation.as_mut().poll(task_cx) {
            if keep_committed_result(&result) {
                return Poll::Ready(result);
            }
            // Cancellation can become visible while the native operation is
            // polled. Only an already-committed Task receipt outranks it.
            if failure.is_none()
                && (ctx.ensure_live().is_err()
                    || cancelled.as_mut().poll(task_cx).is_ready()
                    || additional_cancelled
                        .as_mut()
                        .is_some_and(|signal| signal.as_mut().poll(task_cx).is_ready()))
            {
                failure = Some(McpError::request_cancelled());
            }
            return Poll::Ready(match (result, failure.take()) {
                (Err(error), _) if error.code != McpErrorCode::RequestCancelled => Err(error),
                (_, Some(error)) => Err(error),
                (result, None) => result,
            });
        }
        if failure.is_some() {
            return Poll::Pending;
        }
        match timer.poll(ctx.cx(), Some(ctx), task_cx) {
            Poll::Ready(Ok(())) => {
                timer.restart(ctx.cx());
                task_cx.waker().wake_by_ref();
            }
            Poll::Ready(Err(error)) => {
                failure = Some(error);
                cancellation.cancel();
                task_cx.waker().wake_by_ref();
            }
            Poll::Pending => {}
        }
        Poll::Pending
    })
    .await
}

impl ProxyBackend for ProxyMemoryClient {
    fn async_protocol_era(&self) -> Option<ProtocolEra> {
        Some(ProtocolEra::Modern2026)
    }

    fn supports_catalog_method(&self, method: &str) -> McpResult<bool> {
        discovery_supports_final_capability(&self.discovery, catalog_capability(method)?)
    }

    fn prepare_native_memory_request(&mut self) -> McpResult<Option<PreparedProxyMemoryRequest>> {
        Ok(Some(PreparedProxyMemoryRequest {
            backend: self.clone(),
            allow_tasks: false,
        }))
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
            kind: super::ProxyFinalTaskRequestKind::Memory(PreparedProxyMemoryTaskRequest::new(
                self.clone(),
                operation,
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
            kind: super::ProxyFinalTaskListenerRequestKind::Memory(
                PreparedProxyMemoryTaskListener::new(self.clone(), notifications),
            ),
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
        ClientInfo, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, RequestId, SubscriptionFilter,
    };
    use fastmcp_transport::memory::{MemoryTransport, create_memory_transport_pair_with_capacity};
    use serde_json::{Value, json};

    use crate::proxy::{
        ProxyClient, ProxyPromptCatalog, ProxyResourceCatalog, ProxyResourceTemplateCatalog,
        ProxyToolCatalog, ProxyUpstreamAdapter,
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

    async fn pending<F: Future>(mut future: Pin<&mut F>) {
        std::future::poll_fn(|task_cx| {
            assert!(future.as_mut().poll(task_cx).is_pending());
            Poll::Ready(())
        })
        .await;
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
            assert!(!backend.supports_catalog_listener().unwrap());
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

    struct BytesReader(std::io::Cursor<Vec<u8>>);
    struct BytesWriter(Arc<StdMutex<Vec<u8>>>);

    impl AsyncRead for BytesReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let mut bytes = vec![0; buffer.remaining()];
            let count = std::io::Read::read(&mut self.0, &mut bytes)?;
            buffer.put_slice(&bytes[..count]);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for BytesWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn native_async_stdio_proxy_uses_actual_transport_and_no_private_runtime() {
        run(|cx| async move {
            let input = format!(
                "{}\n{}\n",
                serde_json::to_string(&response(1, discovery(json!({"tools":{}})))).unwrap(),
                serde_json::to_string(&response(
                    2,
                    json!({"resultType":"complete","content":[{"type":"text","text":"native"}]})
                ))
                .unwrap(),
            );
            let output = Arc::new(StdMutex::new(Vec::new()));
            let client = fastmcp_client::AsyncStdioClient::connect_stdio_io(
                &cx,
                BytesReader(std::io::Cursor::new(input.into_bytes())),
                BytesWriter(output.clone()),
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
            assert!(result.encode().unwrap().contains("native"));
            let source = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            let messages: Vec<JsonRpcRequest> = source
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(messages.len(), 2);
            assert_eq!(messages[0].method, "server/discover");
            assert_eq!(messages[1].method, "tools/call");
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
