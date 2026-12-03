//! Typed extension forwarding over caller-owned memory or asynchronous stdio.

use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite};
use asupersync::sync::{Mutex, OwnedMutexGuard, TryLockError};
use fastmcp_client::{MemoryClient, MemoryClientBuilder, MemoryExtensionEvent};
use fastmcp_core::{McpErrorCode, McpRequestCancellation};
use fastmcp_protocol::JsonRpcRequest;
use fastmcp_protocol::extensions::ClientExtensionDiscovery;
use fastmcp_transport::memory::MemoryTransport;

use super::{
    AdmittedSchema, Arc, AuthorizedNotificationPayload, BTreeMap, BoxFuture, DeserializeOwned,
    ErasedExtensionHandler, ExtensionBuilder, ExtensionDescriptor, ExtensionNegotiationError,
    ExtensionRegistration, ExtensionSettings, ExtensionSettingsCompatibilityResolver,
    HandlerBinding, JsonSchemaType, MAX_AUTHORING_SETTINGS_BYTES, MAX_SCHEMA_INSTANCE_BYTES,
    MAX_STDIO_EXTENSION_NOTIFICATION_PARAMS_BYTES, McpContext, McpError, McpResult,
    NegotiatedExtension, NotificationBinding, PendingMethod, PendingNotification, PhantomData,
    ProtocolDescriptor, Serialize, SettingsResolver, Value, compile_schema, encode_bytes,
    encode_value, ensure_live, notification_authorizer, poll_live, retain_schema_identity,
    unbound_handler,
};

const MAX_PENDING_OPERATIONS: usize = 64;
const CLOSE_LOCK_TIMEOUT_NANOS: u64 = 350_000_000;

/// An independently negotiated typed extension on a caller-owned stream.
///
/// Construct this with [`ExtensionRegistration::connect_memory_upstream`] or
/// [`ExtensionRegistration::connect_async_stdio_upstream`]. Both use the same
/// modern native client and typed forwarding routes. Clones share a single
/// receive owner and at most 64 active or waiting operations. No runtime,
/// background reader, thread, process, or reconnect policy is created.
///
/// Requests and standalone notifications acquire fresh upstream metadata and
/// activation proof. Request-owned server notifications require the explicit
/// notification-aware route; their correlation is rebuilt by the downstream
/// request's sink. This handle grants no Tasks or catalog subscription API.
///
/// Cancelling an awaited operation retires its execution and flushes bounded
/// controls before reuse. Dropping the entire forwarding future retains the
/// native client's deferred retirement for its next operation. An interrupted
/// native stdio frame closes the connection instead of replaying partial bytes.
#[derive(Clone)]
pub struct ExtensionMemoryUpstream {
    client: Arc<Mutex<MemoryClient>>,
    descriptor: Arc<ExtensionDescriptor>,
    protocol: ProtocolDescriptor,
    negotiated: NegotiatedExtension,
    pending: Arc<AtomicUsize>,
}

impl std::fmt::Debug for ExtensionMemoryUpstream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExtensionMemoryUpstream")
            .field("extension", &self.descriptor.id())
            .finish_non_exhaustive()
    }
}

impl ExtensionMemoryUpstream {
    /// The immutable complete declaration negotiated on the upstream leg.
    #[must_use]
    pub fn descriptor(&self) -> &ExtensionDescriptor {
        &self.descriptor
    }

    /// Closes both native endpoint directions and retires remaining owners.
    ///
    /// An idle connection can be closed by a cancelled caller. A busy one
    /// requires its caller's timer and waits at most 350 milliseconds, further
    /// bounded by the caller's deadline. Failure to acquire the driver leaves
    /// the active operation intact, and close may be retried. All clones share
    /// the same terminal connection state.
    pub async fn close(&self, cx: &Cx) -> McpResult<()> {
        lock_for_close(Arc::clone(&self.client), cx)
            .await?
            .close(cx)
    }

    fn reserve(&self) -> McpResult<OperationPermit> {
        reserve_operation(&self.pending)
    }
}

async fn lock_for_close<T>(client: Arc<Mutex<T>>, cx: &Cx) -> McpResult<OwnedMutexGuard<T>> {
    match OwnedMutexGuard::try_lock(Arc::clone(&client)) {
        Ok(client) => return Ok(client),
        Err(TryLockError::Poisoned) => return Err(upstream_unavailable()),
        Err(TryLockError::Locked) => {}
    }
    // Do not let Sleep synthesize an ambient timer for a driverless caller.
    if cx.timer_driver().is_none() {
        return Err(McpError::internal_error(
            "Memory extension upstream close requires a caller timer while busy",
        ));
    }
    let bound = cx.now().saturating_add_nanos(CLOSE_LOCK_TIMEOUT_NANOS);
    let deadline = cx
        .budget()
        .deadline
        .map_or(bound, |deadline| deadline.min(bound));
    let mut locking = std::pin::pin!(OwnedMutexGuard::lock(client, cx));
    let mut elapsed = std::pin::pin!(asupersync::time::sleep_until(deadline));
    std::future::poll_fn(|task| {
        let _current = Cx::set_current(Some(cx.clone()));
        cx.masked(|| {
            if cx.now() >= deadline || elapsed.as_mut().poll(task).is_ready() {
                return Poll::Ready(Err(McpError::internal_error(
                    "Memory extension upstream close acquisition timed out",
                )));
            }
            locking
                .as_mut()
                .poll(task)
                .map(|result| result.map_err(|_| upstream_unavailable()))
        })
    })
    .await
}

struct OperationPermit(Arc<AtomicUsize>);

impl Drop for OperationPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn reserve_operation(pending: &Arc<AtomicUsize>) -> McpResult<OperationPermit> {
    pending
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_PENDING_OPERATIONS).then(|| count + 1)
        })
        .map_err(|_| {
            McpError::invalid_request("Memory extension upstream operation capacity exhausted")
        })?;
    Ok(OperationPermit(Arc::clone(pending)))
}

fn upstream_unavailable() -> McpError {
    McpError::internal_error("Memory extension upstream is unavailable")
}

struct MemorySettingsResolver {
    descriptor: ProtocolDescriptor,
    resolve: Arc<SettingsResolver>,
    effective: Arc<OnceLock<ExtensionSettings>>,
}

impl ExtensionSettingsCompatibilityResolver for MemorySettingsResolver {
    fn resolve(
        &mut self,
        descriptor: &ProtocolDescriptor,
        client: &ExtensionSettings,
        server: &ExtensionSettings,
    ) -> Result<ExtensionSettings, ExtensionNegotiationError> {
        let rejected =
            || ExtensionNegotiationError::SettingsCompatibilityRejected(descriptor.id.to_string());
        if descriptor != &self.descriptor {
            return Err(rejected());
        }
        let effective = (self.resolve)(client, server).map_err(|_| rejected())?;
        if self
            .effective
            .get()
            .is_some_and(|expected| expected != &effective)
        {
            return Err(rejected());
        }
        Ok(effective)
    }
}

struct MemoryUpstreamDeclaration {
    descriptor: Arc<ExtensionDescriptor>,
    protocol: ProtocolDescriptor,
    effective: Arc<OnceLock<ExtensionSettings>>,
}

impl MemoryUpstreamDeclaration {
    fn admit(self, cx: &Cx, mut client: MemoryClient) -> McpResult<ExtensionMemoryUpstream> {
        let admission = (|| {
            cx.checkpoint().map_err(|_| McpError::request_cancelled())?;
            if cx
                .budget()
                .deadline
                .is_some_and(|deadline| cx.now() >= deadline)
            {
                return Err(McpError::request_cancelled());
            }
            let negotiated = client
                .session()
                .negotiated_extensions()
                .and_then(|extensions| extensions.active(&self.descriptor.id).cloned())
                .ok_or_else(|| {
                    McpError::invalid_request(
                        "Memory upstream did not activate the typed extension",
                    )
                })?;
            self.effective
                .set(negotiated.effective_settings().settings().clone())
                .map_err(|_| upstream_unavailable())?;
            Ok(negotiated)
        })();
        let negotiated = match admission {
            Ok(negotiated) => negotiated,
            Err(error) => {
                client.close(cx)?;
                return Err(error);
            }
        };
        Ok(ExtensionMemoryUpstream {
            client: Arc::new(Mutex::new(client)),
            descriptor: self.descriptor,
            protocol: self.protocol,
            negotiated,
            pending: Arc::new(AtomicUsize::new(0)),
        })
    }
}

impl ExtensionRegistration {
    /// Independently negotiates this typed contract on a supplied memory peer.
    ///
    /// The builder must have no extension registry. Its client identity,
    /// capability policy and response bounds remain local to the upstream leg.
    /// Settings are validated before discovery and declaration handlers do not
    /// run. Install a second registration with identical schemas using the
    /// typed memory proxy routes. No extension is activated by forwarding a
    /// downstream discovery record or request metadata.
    pub async fn connect_memory_upstream<ClientSettings>(
        self,
        cx: &Cx,
        builder: MemoryClientBuilder,
        transport: MemoryTransport,
        client_settings: &ClientSettings,
    ) -> McpResult<ExtensionMemoryUpstream>
    where
        ClientSettings: Serialize + Sync + ?Sized,
    {
        let (builder, declaration) = self.prepare_memory_upstream(builder, client_settings)?;
        let client = Box::pin(builder.connect(cx, transport)).await?;
        declaration.admit(cx, client)
    }

    /// Negotiates the same contract over caller-owned asynchronous NDJSON I/O.
    ///
    /// Reader and writer must be genuine nonblocking asupersync adapters. No
    /// subprocess, runtime or reader task is created. The returned handle uses
    /// the same typed memory proxy routes, since native stdio and memory share
    /// the modern client's admission, execution and retirement machinery.
    pub async fn connect_async_stdio_upstream<ClientSettings, R, W>(
        self,
        cx: &Cx,
        builder: MemoryClientBuilder,
        reader: R,
        writer: W,
        client_settings: &ClientSettings,
    ) -> McpResult<ExtensionMemoryUpstream>
    where
        ClientSettings: Serialize + Sync + ?Sized,
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (builder, declaration) = self.prepare_memory_upstream(builder, client_settings)?;
        let client = Box::pin(builder.connect_stdio_io(cx, reader, writer)).await?;
        declaration.admit(cx, client)
    }

    fn prepare_memory_upstream<ClientSettings>(
        self,
        builder: MemoryClientBuilder,
        client_settings: &ClientSettings,
    ) -> McpResult<(MemoryClientBuilder, MemoryUpstreamDeclaration)>
    where
        ClientSettings: Serialize + ?Sized,
    {
        let value = encode_value(client_settings, MAX_AUTHORING_SETTINGS_BYTES)?;
        self.client_schema.validate(&value).map_err(|_| {
            McpError::invalid_params("proxy client settings do not satisfy their schema")
        })?;
        let settings = ExtensionSettings::new(value)
            .map_err(|_| McpError::invalid_params("invalid proxy client settings object"))?;
        let discovery = ClientExtensionDiscovery {
            extensions: BTreeMap::from([(self.descriptor.id.clone(), settings)]),
        };
        let descriptors = self.handlers.descriptor_registry().clone();
        let protocol = self.resolver.descriptor;
        let resolver_protocol = protocol.clone();
        let resolve: Arc<SettingsResolver> = Arc::from(self.resolver.resolve);
        let effective = Arc::new(OnceLock::new());
        let resolver_effective = Arc::clone(&effective);
        let builder =
            builder.extension_registry(descriptors, discovery, move || MemorySettingsResolver {
                descriptor: resolver_protocol.clone(),
                resolve: Arc::clone(&resolve),
                effective: Arc::clone(&resolver_effective),
            })?;
        drop(self.handlers);
        Ok((
            builder,
            MemoryUpstreamDeclaration {
                descriptor: self.descriptor,
                protocol,
                effective,
            },
        ))
    }
}

impl<ClientSettings, ServerSettings, Settings>
    ExtensionBuilder<ClientSettings, ServerSettings, Settings>
where
    Settings: DeserializeOwned + Send + Sync + 'static,
{
    /// Forwards a finite typed request to an independent memory or stdio peer.
    ///
    /// Complete schema/descriptor identity and effective settings must agree
    /// on both legs. Typed application parameters cannot inject metadata. Use
    /// the notification-aware route when the contract declares server events.
    pub fn typed_memory_proxy_request<Request, Response>(
        self,
        method: impl Into<String>,
        parameter_schema_id: impl Into<String>,
        result_schema_id: impl Into<String>,
        upstream: ExtensionMemoryUpstream,
    ) -> McpResult<Self>
    where
        Request: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
        Response: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
    {
        if self.descriptor.request_notification.is_some()
            || upstream.descriptor.request_notification.is_some()
        {
            return Err(McpError::invalid_params(
                "Memory request-owned notifications require the notification-aware proxy route",
            ));
        }
        self.register_memory_proxy_request::<Request, Response>(
            method.into(),
            parameter_schema_id.into(),
            result_schema_id.into(),
            upstream,
            None,
        )
    }

    /// Forwards a typed request and its exact request-owned server events.
    ///
    /// The native client admits upstream correlation. The gateway consumes its
    /// metadata and validates the declared event type before the downstream
    /// sink constructs a new envelope bound to the downstream request owner.
    /// A missing downstream sink is rejected before any upstream emission.
    pub fn typed_memory_proxy_request_with_notifications<Request, Response, Notification>(
        self,
        method: impl Into<String>,
        parameter_schema_id: impl Into<String>,
        result_schema_id: impl Into<String>,
        upstream: ExtensionMemoryUpstream,
    ) -> McpResult<Self>
    where
        Request: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
        Response: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
        Notification: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
    {
        let declaration = self
            .descriptor
            .request_notification
            .as_ref()
            .ok_or_else(|| {
                McpError::invalid_params("Memory notification proxy requires a typed declaration")
            })?;
        if upstream.descriptor.request_notification.as_ref() != Some(declaration) {
            return Err(McpError::invalid_params(
                "Memory notification proxy requires matching notification declarations",
            ));
        }
        let schema = self.request_notification_schema.as_ref().ok_or_else(|| {
            McpError::invalid_params("Memory notification proxy requires an admitted schema")
        })?;
        if compile_schema::<Notification>()?.digest != schema.digest {
            return Err(McpError::invalid_params(
                "Memory notification proxy type does not match its declared schema",
            ));
        }
        let notification = MemoryProxyNotification {
            method: declaration.name.clone(),
            schema: Arc::clone(&schema.admitted),
            codec: reencode_notification::<Notification>,
        };
        self.register_memory_proxy_request::<Request, Response>(
            method.into(),
            parameter_schema_id.into(),
            result_schema_id.into(),
            upstream,
            Some(notification),
        )
    }

    fn register_memory_proxy_request<Request, Response>(
        mut self,
        method: String,
        parameter_schema_id: String,
        result_schema_id: String,
        upstream: ExtensionMemoryUpstream,
        notification: Option<MemoryProxyNotification>,
    ) -> McpResult<Self>
    where
        Request: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
        Response: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
    {
        if upstream.descriptor.id != self.descriptor.id
            || !upstream
                .descriptor
                .methods
                .iter()
                .any(|entry| entry.name == method)
        {
            return Err(McpError::invalid_params(
                "Memory upstream does not own this extension method",
            ));
        }
        let (method, parameter_schema, result_schema, total) = self
            .prepare_method::<Request, Response>(method, parameter_schema_id, result_schema_id)?;
        let index = self.pending.len();
        let effective_schema = Arc::clone(&self.effective_schema.admitted);
        retain_schema_identity(
            &mut self.schema_identities,
            &method.parameter_schema_id,
            parameter_schema.digest,
        )?;
        retain_schema_identity(
            &mut self.schema_identities,
            &method.result_schema_id,
            result_schema.digest,
        )?;
        self.proxy_contracts.push(upstream.protocol.clone());
        self.pending.push(PendingMethod {
            parameter_digest: parameter_schema.digest,
            result_digest: result_schema.digest,
            factory: Box::new(move |descriptor| {
                Box::new(TypedMemoryProxyHandler::<Request, Response, Settings> {
                    binding: HandlerBinding {
                        descriptor,
                        method_index: index,
                        parameter_schema: parameter_schema.admitted,
                        result_schema: result_schema.admitted,
                        effective_schema,
                    },
                    upstream,
                    notification,
                    marker: PhantomData,
                })
            }),
        });
        self.descriptor.methods.push(method);
        self.schema_bytes = total;
        Ok(self)
    }

    /// Forwards an authorized typed notification with fresh upstream proof.
    ///
    /// Current-message activation, schema validation and `authorize` precede
    /// forwarding. Completion means the frame committed, not that the peer
    /// acknowledged it. This route allocates no request ID or result waiter
    /// and never retries a notification after an interrupted write.
    pub fn typed_memory_proxy_notification<Notification, Authorize>(
        mut self,
        method: impl Into<String>,
        parameter_schema_id: impl Into<String>,
        activation_metadata_key: impl Into<String>,
        authorize: Authorize,
        upstream: ExtensionMemoryUpstream,
    ) -> McpResult<Self>
    where
        Notification: DeserializeOwned + Serialize + JsonSchemaType + Send + 'static,
        Authorize: Fn(&Notification) -> McpResult<()> + Send + Sync + 'static,
    {
        let (notification, parameter_schema, total) = self.prepare_notification::<Notification>(
            method.into(),
            parameter_schema_id.into(),
            activation_metadata_key.into(),
        )?;
        if upstream.descriptor.id != self.descriptor.id
            || upstream.descriptor.notification.as_ref() != Some(&notification)
        {
            return Err(McpError::invalid_params(
                "Memory upstream does not own this typed client notification contract",
            ));
        }
        retain_schema_identity(
            &mut self.schema_identities,
            &notification.parameter_schema_id,
            parameter_schema.digest,
        )?;
        let effective_schema = Arc::clone(&self.effective_schema.admitted);
        self.proxy_contracts.push(upstream.protocol.clone());
        self.pending_notification = Some(PendingNotification {
            parameter_digest: parameter_schema.digest,
            authorize: notification_authorizer::<Notification, Authorize>(
                Arc::clone(&parameter_schema.admitted),
                authorize,
            ),
            factory: Box::new(move |descriptor| {
                Box::new(TypedMemoryProxyNotification::<Notification, Settings> {
                    binding: NotificationBinding {
                        descriptor,
                        effective_schema,
                    },
                    parameter_schema: parameter_schema.admitted,
                    upstream,
                    marker: PhantomData,
                })
            }),
        });
        self.descriptor.notification = Some(notification);
        self.schema_bytes = total;
        Ok(self)
    }
}

fn admit_settings(
    downstream: &NegotiatedExtension,
    upstream: &NegotiatedExtension,
) -> McpResult<()> {
    if downstream.effective_settings().settings() != upstream.effective_settings().settings() {
        return Err(McpError::invalid_request(
            "Memory extension proxy requires identical effective settings on both legs",
        ));
    }
    Ok(())
}

fn encode_application_value<T: Serialize>(value: &T, limit: usize) -> McpResult<Value> {
    let source = encode_bytes(value, limit)?;
    fastmcp_protocol::admit_raw_jsonrpc_document(&source, limit)
        .map_err(|_| McpError::invalid_params("typed proxy serialization is invalid JSON"))?;
    serde_json::from_slice(&source)
        .map_err(|_| McpError::invalid_params("typed proxy serialization is invalid JSON"))
}

fn application_parameters<T: Serialize>(
    value: &T,
    limit: usize,
    schema: &AdmittedSchema,
) -> McpResult<Value> {
    let value = encode_application_value(value, limit)?;
    if !value.is_object() || value.get("_meta").is_some() {
        return Err(McpError::invalid_params(
            "typed proxy serialization cannot supply framework metadata",
        ));
    }
    schema.validate(&value).map_err(|_| {
        McpError::invalid_params("serialized proxy parameters do not satisfy their schema")
    })?;
    Ok(value)
}

struct MemoryProxyNotification {
    method: String,
    schema: Arc<AdmittedSchema>,
    codec: fn(Value) -> McpResult<Value>,
}

impl MemoryProxyNotification {
    fn relay(&self, context: &McpContext, notification: JsonRpcRequest) -> McpResult<()> {
        ensure_live(context)?;
        if notification.id.is_some() || notification.method != self.method {
            return Err(McpError::invalid_request(
                "Memory notification proxy received another owner or method",
            ));
        }
        let parameters = notification.params.ok_or_else(|| {
            McpError::invalid_request("Memory notification proxy requires notification parameters")
        })?;
        let mut parameters =
            encode_application_value(&parameters, MAX_STDIO_EXTENSION_NOTIFICATION_PARAMS_BYTES)?;
        let object = parameters.as_object_mut().ok_or_else(|| {
            McpError::invalid_request("Memory upstream notification parameters must be an object")
        })?;
        // Native ingress already checked the exact upstream owner. No leg-local
        // correlation, proof or other metadata can enter the downstream sink.
        object.remove("_meta");
        self.schema.validate(&parameters).map_err(|_| {
            McpError::invalid_request("Memory upstream notification violates its typed schema")
        })?;
        let parameters = (self.codec)(parameters)?;
        let parameters = application_parameters(
            &parameters,
            MAX_STDIO_EXTENSION_NOTIFICATION_PARAMS_BYTES,
            &self.schema,
        )?;
        ensure_live(context)?;
        context.emit_request_extension_notification(parameters)
    }
}

fn reencode_notification<Notification: DeserializeOwned + Serialize>(
    parameters: Value,
) -> McpResult<Value> {
    let notification: Notification = serde_json::from_value(parameters).map_err(|_| {
        McpError::invalid_request("Memory upstream notification typed decoding failed")
    })?;
    encode_application_value(&notification, MAX_STDIO_EXTENSION_NOTIFICATION_PARAMS_BYTES)
}

struct TypedMemoryProxyHandler<Request, Response, Settings> {
    binding: HandlerBinding,
    upstream: ExtensionMemoryUpstream,
    notification: Option<MemoryProxyNotification>,
    marker: PhantomData<fn(Request, Settings) -> Response>,
}

impl<Request, Response, Settings> TypedMemoryProxyHandler<Request, Response, Settings>
where
    Request: DeserializeOwned + Serialize + Send + 'static,
    Response: DeserializeOwned + Serialize + Send + 'static,
    Settings: DeserializeOwned + Send + Sync + 'static,
{
    fn prepare(
        &self,
        context: &McpContext,
        negotiated: &NegotiatedExtension,
        parameters: Value,
    ) -> McpResult<Value> {
        let (request, _settings) = self
            .binding
            .decode::<Request, Settings>(context, negotiated, parameters)?;
        admit_settings(negotiated, &self.upstream.negotiated)?;
        if self.notification.is_some() {
            context.ensure_request_extension_notifications_available()?;
        }
        application_parameters(
            &request,
            MAX_SCHEMA_INSTANCE_BYTES,
            &self.binding.parameter_schema,
        )
    }

    async fn forward(&self, context: &McpContext, parameters: Value) -> McpResult<Value> {
        ensure_live(context)?;
        let _permit = self.upstream.reserve()?;
        let mut client = poll_live(context, async {
            OwnedMutexGuard::lock(Arc::clone(&self.upstream.client), context.cx())
                .await
                .map_err(|_| upstream_unavailable())
        })
        .await?;
        let cancellation = McpRequestCancellation::new();
        let method = &self.binding.descriptor.methods[self.binding.method_index];
        let result = poll_live(context, async {
            let mut execution = client
                .execute_final_extension(
                    context.cx(),
                    &cancellation,
                    &self.binding.descriptor.id,
                    &method.name,
                    parameters,
                )
                .await?;
            loop {
                match client
                    .next_extension_event(context.cx(), &cancellation, &mut execution)
                    .await?
                {
                    Some(MemoryExtensionEvent::Result(result)) => return Ok(result),
                    Some(MemoryExtensionEvent::Notification(event)) => {
                        // Ordinary progress is request-owned but is not the
                        // extension's typed event and cannot borrow its sink.
                        if event.method != "notifications/progress" {
                            self.notification
                                .as_ref()
                                .ok_or_else(|| {
                                    McpError::invalid_request(
                                        "Memory extension event requires a notification-aware route",
                                    )
                                })?
                                .relay(context, event)?;
                        }
                    }
                    None => {
                        return Err(McpError::invalid_request(
                            "Memory extension upstream ended without its result",
                        ));
                    }
                }
            }
        })
        .await;
        // poll_live drops the owned execution before returning on cancellation
        // or relay failure. Drop elects native retirement without waiting; this
        // bounded flush commits its control or terminally closes the endpoint.
        if result.is_err() {
            let _ = client.flush_deferred_controls(context.cx()).await;
        }
        drop(client);
        let mut result = result.map_err(safe_upstream_error)?;
        let object = result.as_object_mut().ok_or_else(|| {
            McpError::invalid_request("Memory extension upstream result must be an object")
        })?;
        object.remove("_meta");
        self.binding.result_schema.validate(&result).map_err(|_| {
            McpError::invalid_request("Memory extension upstream result violates its schema")
        })?;
        let response: Response = serde_json::from_value(result).map_err(|_| {
            McpError::invalid_request("Memory extension upstream typed result was rejected")
        })?;
        ensure_live(context)?;
        // Re-admit custom Serialize output as exact JSON before parsing it,
        // preventing duplicate keys or framework metadata from being hidden.
        let result = application_parameters(
            &response,
            MAX_SCHEMA_INSTANCE_BYTES,
            &self.binding.result_schema,
        )?;
        ensure_live(context)?;
        Ok(result)
    }
}

impl<Request, Response, Settings> ErasedExtensionHandler
    for TypedMemoryProxyHandler<Request, Response, Settings>
where
    Request: DeserializeOwned + Serialize + Send + 'static,
    Response: DeserializeOwned + Serialize + Send + 'static,
    Settings: DeserializeOwned + Send + Sync + 'static,
{
    fn invoke(&self, _context: &McpContext, _parameters: Value) -> McpResult<Value> {
        Err(unbound_handler())
    }

    fn invoke_admitted(
        &self,
        _context: &McpContext,
        _negotiated: &NegotiatedExtension,
        _parameters: Value,
    ) -> McpResult<Value> {
        Err(McpError::invalid_request(
            "Memory extension proxy requires asynchronous dispatch",
        ))
    }

    fn invoke_admitted_async<'a>(
        &'a self,
        context: &'a McpContext,
        negotiated: &'a NegotiatedExtension,
        parameters: Value,
    ) -> BoxFuture<'a, McpResult<Value>> {
        Box::pin(async move {
            let parameters = self.prepare(context, negotiated, parameters)?;
            self.forward(context, parameters).await
        })
    }

    fn invoke_response_async<'a>(
        &'a self,
        context: &'a McpContext,
        negotiated: &'a NegotiatedExtension,
        parameters: Value,
        id: fastmcp_protocol::RequestId,
        handler_admission: Option<crate::FinalHandlerAdmission>,
    ) -> BoxFuture<'a, McpResult<fastmcp_protocol::JsonRpcResponse>> {
        Box::pin(async move {
            let parameters = self.prepare(context, negotiated, parameters)?;
            if let Some(admit) = handler_admission {
                admit();
                ensure_live(context)?;
            }
            self.forward(context, parameters)
                .await
                .map(|result| fastmcp_protocol::JsonRpcResponse::success(id, result))
        })
    }
}

struct TypedMemoryProxyNotification<Notification, Settings> {
    binding: NotificationBinding,
    parameter_schema: Arc<AdmittedSchema>,
    upstream: ExtensionMemoryUpstream,
    marker: PhantomData<fn(Notification, Settings)>,
}

impl<Notification, Settings> ErasedExtensionHandler
    for TypedMemoryProxyNotification<Notification, Settings>
where
    Notification: Serialize + Send + 'static,
    Settings: DeserializeOwned + Send + Sync + 'static,
{
    fn invoke(&self, _context: &McpContext, _parameters: Value) -> McpResult<Value> {
        Err(unbound_handler())
    }

    fn invoke_authorized_notification_async<'a>(
        &'a self,
        context: &'a McpContext,
        negotiated: &'a NegotiatedExtension,
        _parameters: &'a Value,
        authorized: AuthorizedNotificationPayload,
    ) -> BoxFuture<'a, McpResult<Value>> {
        Box::pin(async move {
            let (notification, _settings) = self
                .binding
                .prepare::<Notification, Settings>(context, negotiated, authorized)?;
            admit_settings(negotiated, &self.upstream.negotiated)?;
            let parameters = application_parameters(
                &notification,
                MAX_STDIO_EXTENSION_NOTIFICATION_PARAMS_BYTES,
                &self.parameter_schema,
            )?;
            let method = self
                .binding
                .descriptor
                .notification
                .as_ref()
                .ok_or_else(upstream_unavailable)?;
            ensure_live(context)?;
            let _permit = self.upstream.reserve()?;
            let mut client = poll_live(context, async {
                OwnedMutexGuard::lock(Arc::clone(&self.upstream.client), context.cx())
                    .await
                    .map_err(|_| upstream_unavailable())
            })
            .await?;
            let cancellation = McpRequestCancellation::new();
            let result = poll_live(
                context,
                client.notify_final_extension(
                    context.cx(),
                    &cancellation,
                    &self.binding.descriptor.id,
                    &method.name,
                    parameters,
                ),
            )
            .await;
            if result.is_err() {
                let _ = client.flush_deferred_controls(context.cx()).await;
            }
            result.map_err(safe_upstream_error)?;
            ensure_live(context)?;
            Ok(Value::Null)
        })
    }
}

fn safe_upstream_error(error: McpError) -> McpError {
    if error.code == McpErrorCode::RequestCancelled {
        return McpError::request_cancelled();
    }
    McpError::invalid_request("Memory extension upstream operation failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_protocol::extensions::{ExtensionLocalEnablement, NegotiatedExtensionSet};
    use fastmcp_protocol::protocol_policy::{ProtocolEra, ProtocolPolicy};
    use fastmcp_protocol::{ClientInfo, JsonRpcMessage, JsonRpcResponse, RequestId};
    use fastmcp_transport::memory::create_memory_transport_pair_with_capacity;
    use serde_json::json;
    use std::time::Duration;

    use crate::extensions::authoring::{ExtensionContext, ExtensionNotificationContext};
    use crate::extensions::{ExtensionHandlerInvocationError, ExtensionHandlerRegistry};

    type Fields = BTreeMap<String, u64>;
    const EXTENSION: &str = "com.example/memory-math";
    const METHOD: &str = "com.example/multiply";
    const NOTICE: &str = "com.example/value-changed";
    const PROOF: &str = "com.example/activation";
    const EVENT: &str = "com.example/value-produced";
    const OWNER: &str = "com.example/request-owner";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Notices {
        None,
        Client,
        Server,
    }

    #[derive(Default)]
    struct Observations {
        calls: AtomicUsize,
        notices: AtomicUsize,
        client_settings: std::sync::Mutex<Vec<Fields>>,
    }

    fn fields(values: &[(&str, u64)]) -> Fields {
        values
            .iter()
            .map(|(key, value)| ((*key).into(), *value))
            .collect()
    }

    fn builder(
        scale: u64,
        observations: &Arc<Observations>,
    ) -> ExtensionBuilder<Fields, Fields, Fields> {
        let observed = Arc::clone(observations);
        ExtensionBuilder::new(
            EXTENSION,
            1,
            "memory-math-client-v1",
            "memory-math-server-v1",
            fields(&[("version", 1), ("scale", scale)]),
            move |client: Fields, server: Fields| {
                if client.get("version") != server.get("version") {
                    return Err(McpError::invalid_params("incompatible math version"));
                }
                observed.client_settings.lock().unwrap().push(client);
                Ok(fields(&[("scale", server["scale"])]))
            },
        )
        .unwrap()
    }

    fn registration(
        scale: u64,
        notices: Notices,
        observed: &Arc<Observations>,
    ) -> ExtensionRegistration {
        let mut declaration = builder(scale, observed);
        if notices == Notices::Server {
            declaration = declaration
                .typed_request_notification::<Fields>(EVENT, "memory-event-v1", OWNER)
                .unwrap();
        }
        let calls = Arc::clone(observed);
        declaration = declaration
            .typed_request_sync(
                METHOD,
                "memory-input-v1",
                "memory-output-v1",
                move |context: ExtensionContext<'_, Fields>, request: Fields| {
                    context.checkpoint()?;
                    assert!(context.context.cx().blocking_pool_handle().is_none());
                    calls.calls.fetch_add(1, Ordering::SeqCst);
                    let value = request
                        .get("value")
                        .copied()
                        .ok_or_else(|| McpError::invalid_params("missing value"))?;
                    let result = fields(&[("value", value * context.settings()["scale"])]);
                    if notices == Notices::Server {
                        context.notify(&result)?;
                    }
                    Ok(result)
                },
            )
            .unwrap();
        if notices == Notices::Client {
            let effects = Arc::clone(observed);
            declaration = declaration
                .typed_notification_sync(
                    NOTICE,
                    "memory-notice-v1",
                    PROOF,
                    |_: &Fields| Ok(()),
                    move |context: ExtensionNotificationContext<'_, Fields>, _: Fields| {
                        context.checkpoint()?;
                        effects.notices.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    },
                )
                .unwrap();
        }
        declaration.build().unwrap()
    }

    fn proxy_registration(
        scale: u64,
        notices: Notices,
        upstream: &ExtensionMemoryUpstream,
        observed: &Arc<Observations>,
        authorizations: &Arc<AtomicUsize>,
    ) -> ExtensionRegistration {
        let mut declaration = builder(scale, observed);
        declaration = if notices == Notices::Server {
            declaration
                .typed_request_notification::<Fields>(EVENT, "memory-event-v1", OWNER)
                .unwrap()
                .typed_memory_proxy_request_with_notifications::<Fields, Fields, Fields>(
                    METHOD,
                    "memory-input-v1",
                    "memory-output-v1",
                    upstream.clone(),
                )
                .unwrap()
        } else {
            declaration
                .typed_memory_proxy_request::<Fields, Fields>(
                    METHOD,
                    "memory-input-v1",
                    "memory-output-v1",
                    upstream.clone(),
                )
                .unwrap()
        };
        if notices == Notices::Client {
            let checks = Arc::clone(authorizations);
            declaration = declaration
                .typed_memory_proxy_notification::<Fields, _>(
                    NOTICE,
                    "memory-notice-v1",
                    PROOF,
                    move |notice| {
                        checks.fetch_add(1, Ordering::SeqCst);
                        if notice.get("value") == Some(&0) {
                            return Err(McpError::invalid_params("notice is not authorized"));
                        }
                        Ok(())
                    },
                    upstream.clone(),
                )
                .unwrap();
        }
        declaration.build().unwrap()
    }

    fn service(registration: ExtensionRegistration) -> crate::Server {
        crate::ServerBuilder::try_new_with_fixed_protocol_policy(
            "memory-extension-peer",
            "1",
            ProtocolPolicy::ModernOnly,
        )
        .unwrap()
        .extension(registration)
        .unwrap()
        .try_build()
        .unwrap()
    }

    fn client_builder() -> MemoryClientBuilder {
        MemoryClientBuilder::new(ClientInfo {
            name: "independent-memory-gateway".into(),
            version: "1".into(),
        })
    }

    fn request(id: i64, value: Value) -> JsonRpcRequest {
        JsonRpcRequest::new(
            METHOD,
            Some(json!({
                "value": value,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {
                        "extensions": {(EXTENSION): {"version":1,"hint":22}}
                    },
                    "io.modelcontextprotocol/clientInfo": {"name":"downstream-peer","version":"1"},
                    "com.example/private-proof": "downstream-only"
                }
            })),
            id,
        )
    }

    fn notification(value: u64) -> JsonRpcMessage {
        JsonRpcMessage::Request(JsonRpcRequest::notification(
            NOTICE,
            Some(json!({
                "value":value,
                "_meta": {
                    (PROOF): {"version":1,"hint":22},
                    "com.example/private-proof":"downstream-only"
                }
            })),
        ))
    }

    async fn response(cx: &Cx, peer: &mut MemoryTransport, id: i64) -> JsonRpcResponse {
        let JsonRpcMessage::Response(response) = peer.recv_async(cx).await.unwrap() else {
            panic!("expected the downstream result");
        };
        assert_eq!(response.id, Some(RequestId::Number(id)));
        response
    }

    async fn incoming(cx: &Cx, peer: &mut MemoryTransport, method: &str) -> JsonRpcRequest {
        let JsonRpcMessage::Request(request) = peer.recv_async(cx).await.unwrap() else {
            panic!("expected an upstream request or control");
        };
        assert_eq!(request.method, method);
        request
    }

    async fn assert_no_send(cx: &Cx, peer: &mut MemoryTransport) {
        let mut receive = Box::pin(peer.recv_async(cx));
        assert!(
            std::future::poll_fn(|task| Poll::Ready(receive.as_mut().poll(task)))
                .await
                .is_pending(),
            "refused routing must leave the upstream queue unchanged"
        );
    }

    fn run<F: Future<Output = ()>>(native: bool, test: impl FnOnce(Cx) -> F) {
        let builder = RuntimeBuilder::current_thread().blocking_threads(0, 0);
        let builder = if native {
            builder.with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        } else {
            builder
        };
        let runtime = builder.build().unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            assert!(cx.blocking_pool_handle().is_none());
            asupersync::time::timeout(cx.now(), Duration::from_secs(10), test(cx))
                .await
                .expect("typed proxy must progress within its caller-owned lifetime");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    async fn exercise_roundtrip(cx: Cx, native: bool) {
        let observations = Arc::new(Observations::default());
        let declaration_calls = Arc::new(Observations::default());
        let upstream_server = service(registration(3, Notices::Client, &observations));
        let declaration = registration(3, Notices::Client, &declaration_calls);
        let settings = fields(&[("version", 1), ("hint", 11)]);
        let (mut serving_upstream, upstream) = if native {
            #[cfg(unix)]
            {
                let (server_reader, client_writer) =
                    fastmcp_transport::create_native_pipe(&cx).unwrap();
                let (client_reader, server_writer) =
                    fastmcp_transport::create_native_pipe(&cx).unwrap();
                let serving = cx
                    .spawn(move |server_cx| async move {
                        upstream_server
                            .serve_stdio_io(&server_cx, server_reader, server_writer)
                            .await
                    })
                    .unwrap();
                let upstream = declaration
                    .connect_async_stdio_upstream(
                        &cx,
                        client_builder(),
                        client_reader,
                        client_writer,
                        &settings,
                    )
                    .await
                    .unwrap();
                (serving, upstream)
            }
            #[cfg(not(unix))]
            panic!("native pipe test requires Unix");
        } else {
            let (transport, peer) = create_memory_transport_pair_with_capacity(1);
            let serving = cx
                .spawn(move |server_cx| async move {
                    upstream_server.serve_memory(&server_cx, peer).await
                })
                .unwrap();
            let upstream = declaration
                .connect_memory_upstream(&cx, client_builder(), transport, &settings)
                .await
                .unwrap();
            (serving, upstream)
        };
        assert_eq!(upstream.descriptor().id(), EXTENSION);
        let downstream_observations = Arc::new(Observations::default());
        let authorizations = Arc::new(AtomicUsize::new(0));
        let gateway = service(proxy_registration(
            3,
            Notices::Client,
            &upstream,
            &downstream_observations,
            &authorizations,
        ));
        let (mut peer, transport) = create_memory_transport_pair_with_capacity(1);
        let mut serving_gateway = cx
            .spawn(
                move |server_cx| async move { gateway.serve_memory(&server_cx, transport).await },
            )
            .unwrap();
        peer.send_async(&cx, &JsonRpcMessage::Request(request(501, json!(7))))
            .await
            .unwrap();
        let result = response(&cx, &mut peer, 501).await;
        assert!(result.error.is_none(), "{result:?}");
        assert_eq!(result.result.unwrap(), json!({"value":21}));
        peer.send_async(&cx, &notification(4)).await.unwrap();
        while observations.notices.load(Ordering::SeqCst) != 1 {
            asupersync::runtime::yield_now().await;
        }
        assert_eq!(
            observations.client_settings.lock().unwrap().last().unwrap()["hint"],
            11
        );
        assert_eq!(
            downstream_observations
                .client_settings
                .lock()
                .unwrap()
                .last()
                .unwrap()["hint"],
            22
        );
        let upstream_resolutions = observations.client_settings.lock().unwrap().len();
        peer.send_async(&cx, &notification(0)).await.unwrap();
        while authorizations.load(Ordering::SeqCst) != 2 {
            asupersync::runtime::yield_now().await;
        }
        assert_eq!(observations.notices.load(Ordering::SeqCst), 1);
        assert_eq!(
            observations.client_settings.lock().unwrap().len(),
            upstream_resolutions
        );
        peer.send_async(&cx, &JsonRpcMessage::Request(request(502, json!("7"))))
            .await
            .unwrap();
        assert!(response(&cx, &mut peer, 502).await.error.is_some());
        assert_eq!(observations.calls.load(Ordering::SeqCst), 1);
        peer.send_async(&cx, &JsonRpcMessage::Request(request(503, json!(9))))
            .await
            .unwrap();
        assert_eq!(
            response(&cx, &mut peer, 503).await.result.unwrap(),
            json!({"value":27})
        );
        assert_eq!(declaration_calls.calls.load(Ordering::SeqCst), 0);
        assert_eq!(declaration_calls.notices.load(Ordering::SeqCst), 0);
        assert!(cx.checkpoint().is_ok());
        drop(peer);
        serving_gateway.join(&cx).await.unwrap().unwrap();
        upstream.close(&cx).await.unwrap();
        serving_upstream.join(&cx).await.unwrap().unwrap();
    }

    #[test]
    fn memory_proxy_roundtrip_and_leg_local_notification_proofs() {
        run(false, |cx| exercise_roundtrip(cx, false));
    }

    #[cfg(unix)]
    #[test]
    fn async_stdio_proxy_roundtrip_and_notification_proofs() {
        run(true, |cx| exercise_roundtrip(cx, true));
    }

    #[test]
    fn memory_proxy_request_notifications_rebuild_downstream_owner() {
        run(false, |cx| async move {
            let observed = Arc::new(Observations::default());
            let server = service(registration(3, Notices::Server, &observed));
            let (transport, peer) = create_memory_transport_pair_with_capacity(1);
            let mut serving_upstream = cx
                .spawn(move |server_cx| async move { server.serve_memory(&server_cx, peer).await })
                .unwrap();
            let declaration_calls = Arc::new(Observations::default());
            let upstream = registration(3, Notices::Server, &declaration_calls)
                .connect_memory_upstream(
                    &cx,
                    client_builder(),
                    transport,
                    &fields(&[("version", 1)]),
                )
                .await
                .unwrap();
            assert!(
                builder(3, &Arc::new(Observations::default()))
                    .typed_memory_proxy_request::<Fields, Fields>(
                        METHOD,
                        "memory-input-v1",
                        "memory-output-v1",
                        upstream.clone()
                    )
                    .is_err(),
                "the ordinary request route cannot silently drop declared server events"
            );
            let gateway = service(proxy_registration(
                3,
                Notices::Server,
                &upstream,
                &Arc::new(Observations::default()),
                &Arc::new(AtomicUsize::new(0)),
            ));
            let (mut peer, transport) = create_memory_transport_pair_with_capacity(1);
            let mut serving_gateway =
                cx.spawn(move |server_cx| async move {
                    gateway.serve_memory(&server_cx, transport).await
                })
                .unwrap();
            for (id, value) in [(702, 7), (703, 9)] {
                peer.send_async(&cx, &JsonRpcMessage::Request(request(id, json!(value))))
                    .await
                    .unwrap();
                let event = incoming(&cx, &mut peer, EVENT).await;
                assert!(event.id.is_none());
                assert_eq!(
                    event.params.unwrap(),
                    json!({"value":value * 3,"_meta":{(OWNER):id}})
                );
                let result = response(&cx, &mut peer, id).await;
                assert!(result.error.is_none(), "{result:?}");
                assert_eq!(result.result.unwrap(), json!({"value":value * 3}));
            }
            assert_eq!(observed.calls.load(Ordering::SeqCst), 2);
            assert_eq!(declaration_calls.calls.load(Ordering::SeqCst), 0);
            drop(peer);
            serving_gateway.join(&cx).await.unwrap().unwrap();
            upstream.close(&cx).await.unwrap();
            serving_upstream.join(&cx).await.unwrap().unwrap();
        });
    }

    async fn raw_upstream(cx: &Cx) -> (ExtensionMemoryUpstream, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
        peer.send_async(
            cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(1),
                json!({
                    "resultType":"complete",
                    "supportedVersions":["2026-07-28"],
                    "capabilities":{"extensions":{(EXTENSION):{"version":1,"scale":3}}},
                    "ttlMs":0,
                    "cacheScope":"private"
                }),
            )),
        )
        .await
        .unwrap();
        let upstream = registration(3, Notices::None, &Arc::new(Observations::default()))
            .connect_memory_upstream(
                cx,
                client_builder(),
                transport,
                &fields(&[("version", 1), ("hint", 11)]),
            )
            .await
            .unwrap();
        let opening = incoming(cx, &mut peer, "server/discover").await;
        assert_eq!(opening.id, Some(RequestId::Number(1)));
        (upstream, peer)
    }

    struct Harness {
        handlers: ExtensionHandlerRegistry,
        negotiated: NegotiatedExtensionSet,
        id: fastmcp_protocol::ExtensionId,
    }

    impl Harness {
        fn new(registration: ExtensionRegistration) -> Self {
            let id = fastmcp_protocol::ExtensionId::parse(EXTENSION).unwrap();
            let (mut handlers, discovery, mut resolver) = registration.into_parts();
            handlers.freeze().unwrap();
            let mut enabled = ExtensionLocalEnablement::default();
            enabled.enable(id.clone());
            let negotiated = handlers
                .descriptor_registry()
                .negotiate(
                    ProtocolEra::Modern2026,
                    &enabled,
                    &ClientExtensionDiscovery {
                        extensions: BTreeMap::from([(
                            id.clone(),
                            ExtensionSettings::new(json!({"version":1,"hint":22})).unwrap(),
                        )]),
                    },
                    &discovery,
                    &mut resolver,
                )
                .unwrap();
            Self {
                handlers,
                negotiated,
                id,
            }
        }

        async fn invoke(
            &self,
            context: &McpContext,
            request: &JsonRpcRequest,
        ) -> Result<Value, ExtensionHandlerInvocationError> {
            self.handlers
                .invoke_async(
                    context,
                    &self.negotiated,
                    ProtocolEra::Modern2026,
                    &self.id,
                    request,
                )
                .await
        }
    }

    fn harness(upstream: &ExtensionMemoryUpstream, scale: u64) -> Harness {
        Harness::new(proxy_registration(
            scale,
            Notices::None,
            upstream,
            &Arc::new(Observations::default()),
            &Arc::new(AtomicUsize::new(0)),
        ))
    }

    #[test]
    fn memory_proxy_rejects_settings_and_schema_mismatch_without_upstream_send() {
        run(false, |cx| async move {
            let (upstream, mut peer) = raw_upstream(&cx).await;
            assert!(
                builder(3, &Arc::new(Observations::default()))
                    .typed_memory_proxy_request::<Fields, BTreeMap<String, String>>(
                        METHOD,
                        "memory-input-v1",
                        "memory-output-v1",
                        upstream.clone(),
                    )
                    .unwrap()
                    .build()
                    .is_err(),
                "same schema identity cannot conceal another compiled result schema"
            );
            assert_no_send(&cx, &mut peer).await;
            let mismatch = harness(&upstream, 5);
            let context = McpContext::new(cx.clone(), 801);
            assert!(
                mismatch
                    .invoke(&context, &request(801, json!(7)))
                    .await
                    .is_err()
            );
            assert_eq!(upstream.pending.load(Ordering::Acquire), 0);
            assert_no_send(&cx, &mut peer).await;

            let matching = harness(&upstream, 3);
            let request = request(802, json!(7));
            let mut operation = Box::pin(matching.invoke(&context, &request));
            assert!(
                std::future::poll_fn(|task| Poll::Ready(operation.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            let forwarded = incoming(&cx, &mut peer, METHOD).await;
            assert_eq!(
                forwarded.id,
                Some(RequestId::Number(2)),
                "refusals consume no upstream request ID"
            );
            let parameters = forwarded.params.unwrap();
            assert_eq!(
                parameters["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                "independent-memory-gateway"
            );
            assert_eq!(
                parameters["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                    [EXTENSION]["hint"],
                11
            );
            assert!(
                parameters["_meta"]
                    .get("com.example/private-proof")
                    .is_none()
            );
            peer.send_async(
                &cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(
                    RequestId::Number(2),
                    json!({"value":21}),
                )),
            )
            .await
            .unwrap();
            assert_eq!(operation.await.unwrap(), json!({"value":21}));
            upstream.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn memory_proxy_rejects_forged_notification_and_result_schema() {
        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = Arc::clone(&emitted);
        let context = McpContext::new(Cx::for_testing(), 41)
            .with_request_extension_notification_sender(Arc::new(move |value| {
                output.lock().unwrap().push(value);
                Ok(())
            }));
        let relay = MemoryProxyNotification {
            method: EVENT.into(),
            schema: compile_schema::<Fields>().unwrap().admitted,
            codec: reencode_notification::<Fields>,
        };
        relay
            .relay(
                &context,
                JsonRpcRequest::notification(
                    EVENT,
                    Some(json!({"value":7,"_meta":{(OWNER):2,"com.example/private":"secret"}})),
                ),
            )
            .unwrap();
        for event in [
            JsonRpcRequest::notification("com.example/other", Some(json!({"value":7}))),
            JsonRpcRequest::new(EVENT, Some(json!({"value":7})), 2),
            JsonRpcRequest::notification(EVENT, Some(json!({"value":"7"}))),
        ] {
            assert!(relay.relay(&context, event).is_err());
            assert_eq!(*emitted.lock().unwrap(), [json!({"value":7})]);
        }
        run(false, |cx| async move {
            let (upstream, mut peer) = raw_upstream(&cx).await;
            let gateway = harness(&upstream, 3);
            for (index, value) in [json!(21), json!("21"), json!(27)].into_iter().enumerate() {
                let context = McpContext::new(cx.clone(), 810 + index as u64);
                let request = request(810 + index as i64, json!(7));
                let mut operation = Box::pin(gateway.invoke(&context, &request));
                assert!(
                    std::future::poll_fn(|task| Poll::Ready(operation.as_mut().poll(task)))
                        .await
                        .is_pending()
                );
                let forwarded = incoming(&cx, &mut peer, METHOD).await;
                peer.send_async(
                    &cx,
                    &JsonRpcMessage::Response(JsonRpcResponse::success(
                        forwarded.id.unwrap(),
                        json!({"value":value,"_meta":{"com.example/private":"upstream-secret"}}),
                    )),
                )
                .await
                .unwrap();
                let result = operation.await;
                if index == 1 {
                    assert!(result.is_err());
                    assert!(!format!("{result:?}").contains("upstream-secret"));
                } else {
                    assert_eq!(result.unwrap(), json!({"value":value}));
                }
            }
            assert!(cx.checkpoint().is_ok());
            upstream.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn memory_proxy_serialization_cannot_inject_or_collapse_metadata() {
        #[derive(serde::Deserialize)]
        struct RewrittenValue {
            value: u64,
        }

        impl JsonSchemaType for RewrittenValue {
            fn schema_body(generator: &mut fastmcp_protocol::schema::SchemaGenerator) -> Value {
                Fields::schema_body(generator)
            }
        }

        impl Serialize for RewrittenValue {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;

                let mut object = serializer.serialize_map(None)?;
                if self.value == 4 {
                    object.serialize_entry("value", "changed-type")?;
                } else {
                    object.serialize_entry("value", &self.value)?;
                }
                if self.value == 2 {
                    object.serialize_entry("value", &self.value)?;
                }
                if self.value == 3 {
                    object.serialize_entry("_meta", &json!({(OWNER): "forged"}))?;
                }
                object.end()
            }
        }

        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = Arc::clone(&emitted);
        let context = McpContext::new(Cx::for_testing(), 41)
            .with_request_extension_notification_sender(Arc::new(move |value| {
                output.lock().unwrap().push(value);
                Ok(())
            }));
        let relay = MemoryProxyNotification {
            method: EVENT.into(),
            schema: compile_schema::<Fields>().unwrap().admitted,
            codec: reencode_notification::<RewrittenValue>,
        };
        for value in 1..=4 {
            let result = relay.relay(
                &context,
                JsonRpcRequest::notification(EVENT, Some(json!({"value": value}))),
            );
            assert_eq!(result.is_ok(), value == 1);
            assert_eq!(*emitted.lock().unwrap(), [json!({"value": 1})]);
        }

        run(false, |cx| async move {
            let (upstream, mut peer) = raw_upstream(&cx).await;
            let input_gateway = Harness::new(
                builder(3, &Arc::new(Observations::default()))
                    .typed_memory_proxy_request::<RewrittenValue, Fields>(
                        METHOD,
                        "memory-input-v1",
                        "memory-output-v1",
                        upstream.clone(),
                    )
                    .unwrap()
                    .build()
                    .unwrap(),
            );
            for value in 2..=4 {
                let context = McpContext::new(cx.clone(), 850 + value);
                let request = request(850 + value as i64, json!(value));
                assert!(input_gateway.invoke(&context, &request).await.is_err());
                assert_no_send(&cx, &mut peer).await;
                assert_eq!(upstream.pending.load(Ordering::Acquire), 0);
            }
            let output_gateway = Harness::new(
                builder(3, &Arc::new(Observations::default()))
                    .typed_memory_proxy_request::<Fields, RewrittenValue>(
                        METHOD,
                        "memory-input-v1",
                        "memory-output-v1",
                        upstream.clone(),
                    )
                    .unwrap()
                    .build()
                    .unwrap(),
            );
            for value in 1..=5 {
                let context = McpContext::new(cx.clone(), 860 + value);
                let request = request(860 + value as i64, json!(value));
                let gateway = if value == 1 {
                    &input_gateway
                } else {
                    &output_gateway
                };
                let mut operation = Box::pin(gateway.invoke(&context, &request));
                assert!(
                    std::future::poll_fn(|task| Poll::Ready(operation.as_mut().poll(task)))
                        .await
                        .is_pending()
                );
                let forwarded = incoming(&cx, &mut peer, METHOD).await;
                peer.send_async(
                    &cx,
                    &JsonRpcMessage::Response(JsonRpcResponse::success(
                        forwarded.id.unwrap(),
                        json!({"value": value}),
                    )),
                )
                .await
                .unwrap();
                let result = operation.await;
                if value == 1 || value == 5 {
                    assert_eq!(result.unwrap(), json!({"value": value}));
                } else {
                    assert!(
                        result.is_err(),
                        "typed output must reject duplicate keys, metadata and schema changes"
                    );
                }
                assert_eq!(upstream.pending.load(Ordering::Acquire), 0);
            }
            assert!(cx.checkpoint().is_ok());
            upstream.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn memory_proxy_cancel_and_drop_retire_native_owner() {
        run(false, |cx| async move {
            let (upstream, mut peer) = raw_upstream(&cx).await;
            let gateway = harness(&upstream, 3);
            let context = McpContext::new(cx.clone(), 901);
            let first = request(901, json!(7));
            let mut operation = Box::pin(gateway.invoke(&context, &first));
            assert!(
                std::future::poll_fn(|task| Poll::Ready(operation.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            let sent = incoming(&cx, &mut peer, METHOD).await;
            assert!(context.request_cancellation().cancel());
            let error = operation.await.unwrap_err();
            assert!(
                matches!(error, ExtensionHandlerInvocationError::Handler(error) if error.code == McpErrorCode::RequestCancelled)
            );
            let control = incoming(&cx, &mut peer, "notifications/cancelled").await;
            assert_eq!(
                control.params.unwrap()["requestId"],
                serde_json::to_value(sent.id.clone().unwrap()).unwrap()
            );
            assert_eq!(upstream.pending.load(Ordering::Acquire), 0);
            peer.send_async(
                &cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(
                    sent.id.unwrap(),
                    json!({"value":999}),
                )),
            )
            .await
            .unwrap();

            let live_context = McpContext::new(cx.clone(), 902);
            let second = request(902, json!(9));
            let mut dropped = Box::pin(gateway.invoke(&live_context, &second));
            assert!(
                std::future::poll_fn(|task| Poll::Ready(dropped.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            let sent = incoming(&cx, &mut peer, METHOD).await;
            drop(dropped);
            assert_eq!(upstream.pending.load(Ordering::Acquire), 0);
            let third = request(903, json!(5));
            let mut sibling = Box::pin(gateway.invoke(&live_context, &third));
            assert!(
                std::future::poll_fn(|task| Poll::Ready(sibling.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            let control = incoming(&cx, &mut peer, "notifications/cancelled").await;
            assert_eq!(
                control.params.unwrap()["requestId"],
                serde_json::to_value(sent.id.unwrap()).unwrap()
            );
            assert!(
                std::future::poll_fn(|task| Poll::Ready(sibling.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            let sent = incoming(&cx, &mut peer, METHOD).await;
            peer.send_async(
                &cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(
                    sent.id.unwrap(),
                    json!({"value":15}),
                )),
            )
            .await
            .unwrap();
            assert_eq!(sibling.await.unwrap(), json!({"value":15}));
            assert_eq!(upstream.pending.load(Ordering::Acquire), 0);
            assert!(cx.checkpoint().is_ok());
            upstream.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn memory_proxy_capacity_and_close_are_bounded() {
        let pending = Arc::new(AtomicUsize::new(0));
        let mut permits = (0..MAX_PENDING_OPERATIONS)
            .map(|_| reserve_operation(&pending).unwrap())
            .collect::<Vec<_>>();
        assert!(reserve_operation(&pending).is_err());
        drop(permits.pop());
        let replacement = reserve_operation(&pending).unwrap();
        assert!(reserve_operation(&pending).is_err());
        drop(permits);
        assert_eq!(pending.load(Ordering::Acquire), 1);
        drop(replacement);
        assert_eq!(pending.load(Ordering::Acquire), 0);
        run(false, |cx| async move {
            let client = Arc::new(Mutex::new(()));
            let driverless = Cx::for_testing();
            drop(
                lock_for_close(Arc::clone(&client), &driverless)
                    .await
                    .unwrap(),
            );
            let held = OwnedMutexGuard::lock(Arc::clone(&client), &cx)
                .await
                .unwrap();
            assert!(
                lock_for_close(Arc::clone(&client), &driverless)
                    .await
                    .is_err()
            );
            let child = cx
                .open_child_region(asupersync::cx::child_region::ChildRegionSpec::inherit())
                .await
                .unwrap();
            child.cx().cancel_with(
                asupersync::types::CancelKind::Shutdown,
                Some("bounded proxy cleanup"),
            );
            let closing = lock_for_close(Arc::clone(&client), child.cx()).await;
            assert!(closing.is_err());
            drop(held);
            drop(lock_for_close(client, child.cx()).await.unwrap());
            assert!(child.cx().is_cancel_requested());
            assert!(cx.checkpoint().is_ok());
            child.close().await.unwrap();
        });
    }
}
