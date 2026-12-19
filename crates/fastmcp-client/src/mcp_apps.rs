//! Browser-agnostic MCP Apps Host/View runtime.
//!
//! An embedder supplies the carrier (a webview, iframe adapter, or the bounded
//! in-memory pair below). This module never renders HTML and never routes Apps
//! messages through MCP client/server RPC.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;

use crate::{CoreResult, FinalCoreResult};
use asupersync::Cx;
use asupersync::channel::mpsc::{self, Receiver, Sender};
use asupersync::combinator::select::{Either, Select};
use asupersync::time::Sleep;
use asupersync::types::Time;
use fastmcp_core::runtime::{CallerContextFuture, with_caller_context};
use fastmcp_core::{McpError, McpRequestCancellation, McpResult};
use fastmcp_protocol::{
    MAX_MCP_APPS_BRIDGE_IN_FLIGHT, MCP_APPS_HOST_VIEW_PROTOCOL_VERSION, MCP_APPS_HTML_MIME_TYPE,
    McpAppsBridgeAdmission, McpAppsBridgeDirection, McpAppsBridgeError,
    McpAppsBridgeImplementation, McpAppsBridgeLifecycle, McpAppsBridgeRequestId,
    McpAppsCancelledControlParams, McpAppsContentBlockModalities, McpAppsControlDisposition,
    McpAppsDisplayMode, McpAppsDisplayModeParams, McpAppsHostCapabilities, McpAppsHostContext,
    McpAppsHostIdAllocator, McpAppsHostNotification, McpAppsHostRequest, McpAppsHostResponse,
    McpAppsHostToView, McpAppsInitializeParams, McpAppsInitializeResult, McpAppsJsonRpcEnvelope,
    McpAppsJsonRpcError, McpAppsJsonRpcRequestId, McpAppsOperationResult,
    McpAppsPinnedHostCapabilities, McpAppsPinnedHostContext, McpAppsPinnedInitializeParams,
    McpAppsPinnedInitializeResult, McpAppsProgressControlParams, McpAppsResourceTeardownParams,
    McpAppsRoutedMethod, McpAppsSamplingParams, McpAppsSamplingResult,
    McpAppsUpdateModelContextParams, McpAppsViewLifecycle, McpAppsViewNotification,
    McpAppsViewRequest, McpAppsViewResponse, McpAppsViewToHost,
};
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts, states,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(feature = "websocket-experimental")]
mod websocket;
#[cfg(feature = "websocket-experimental")]
pub use websocket::McpAppsWebSocketClientWirePolicy;

/// Aggregate encoded-data budget for this View's isolated tool catalog,
/// pagination, and retained Host request outcomes. Shared descriptors are
/// conservatively charged at every retained reference.
pub const MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES: usize = 1024 * 1024;
/// Maximum tools in one complete, isolated View catalog.
pub const MAX_MCP_APPS_VIEW_TOOLS: usize = 1_024;

/// Trusted Host identity for one same-server catalog authorization. These
/// values come from the embedder's admitted View and authenticated MCP client,
/// never from an Apps request. They are retained privately and never emitted.
#[derive(Clone, PartialEq, Eq)]
pub struct McpAppsCatalogBinding {
    pub view_id: String,
    pub resource_uri: String,
    pub origin: String,
    pub principal_id: String,
    pub server_id: String,
    pub revision: String,
}

impl McpAppsCatalogBinding {
    /// Shares native Host admission with managed runners before they acquire
    /// credentials or perform discovery. The labels remain trusted Host input.
    pub(crate) fn validate(&self) -> Result<(), McpAppsHostError> {
        if [
            &self.view_id,
            &self.resource_uri,
            &self.origin,
            &self.principal_id,
            &self.server_id,
            &self.revision,
        ]
        .iter()
        .any(|value| value.is_empty() || value.len() > MAX_APPS_CATALOG_CURSOR_BYTES)
            || fastmcp_protocol::common_types::AbsoluteUri::parse(self.resource_uri.clone())
                .is_err()
        {
            return Err(invalid_view_result());
        }
        Ok(())
    }
}

impl fmt::Debug for McpAppsCatalogBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("McpAppsCatalogBinding([redacted])")
    }
}

/// One admitted tool owned by exactly one Apps View. The descriptor remains
/// untrusted display/policy input and is never added to an MCP server catalog.
#[derive(Clone, Debug)]
pub struct McpAppsViewTool {
    descriptor: fastmcp_protocol::FinalTool,
    input_schema: fastmcp_protocol::schema::AdmittedSchema,
    output_schema: Option<fastmcp_protocol::schema::AdmittedSchema>,
    retained_bytes: usize,
}

impl McpAppsViewTool {
    /// The exact admitted descriptor, including untrusted hints and metadata.
    #[must_use]
    pub const fn descriptor(&self) -> &fastmcp_protocol::FinalTool {
        &self.descriptor
    }
}

/// One completely admitted page of the View's app-tool catalog.
#[derive(Clone, Debug)]
pub struct McpAppsViewToolsPage {
    pub tools: Vec<Arc<McpAppsViewTool>>,
    pub next_cursor: Option<String>,
}

/// The isolated pre-final Apps result of a Host invocation of a View tool.
/// Absence of `isError` has effective false and stays absent in the value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpAppsViewCallToolResult {
    pub content: Vec<fastmcp_protocol::common_types::ContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl McpAppsViewCallToolResult {
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.is_error.unwrap_or(false)
    }
}

/// Exactly one terminal outcome for a Host-originated Apps request. Peer
/// errors are data only: their codes cannot trigger retry or another protocol.
#[derive(Clone, Debug)]
pub enum McpAppsHostRequestOutcome {
    ToolsList(McpAppsViewToolsPage),
    ToolCall(McpAppsViewCallToolResult),
    Ping,
    PeerError(McpAppsJsonRpcError),
    /// The matching peer response failed the isolated result/schema contract.
    InvalidResponse,
    /// The Host cancelled this exact request after committing its control.
    Cancelled,
    /// The catalog changed while this request was outstanding.
    CatalogChanged,
    /// This request's original idle or absolute deadline elapsed.
    DeadlineExceeded,
    /// The View closed before this request could deliver a terminal result.
    ViewClosed,
}

/// A correlated, validated terminal result retained until the caller takes it.
#[derive(Clone, Debug)]
pub struct McpAppsWireHostResponse {
    pub request_id: McpAppsJsonRpcRequestId,
    pub method: McpAppsRoutedMethod,
    pub outcome: McpAppsHostRequestOutcome,
}

/// Immutable witness that the owning MCP client completed bilateral Apps
/// activation for the exact connection that created this Host. It cannot be
/// constructed outside this crate and is retained for the Host lifetime.
#[derive(Clone, Debug)]
pub(crate) struct McpAppsActivationProof(fastmcp_protocol::extensions::McpAppsActivationReceipt);

impl McpAppsActivationProof {
    pub(crate) fn from_activation_receipt(
        receipt: Option<&fastmcp_protocol::extensions::McpAppsActivationReceipt>,
    ) -> Result<Self, McpAppsHostError> {
        receipt
            .cloned()
            .map(Self)
            .ok_or(McpAppsHostError::NotNegotiated)
    }

    fn admission(&self) -> fastmcp_protocol::McpAppsBridgeAdmission {
        fastmcp_protocol::McpAppsBridgeAdmission::new(self.0.clone())
    }
}

/// An embedder-owned, cancellation-aware Host/View carrier.
///
/// This deliberately transports typed Apps messages instead of browser values.
/// A browser adapter can translate to JSON-RPC `postMessage`; native hosts and
/// deterministic tests can implement it without a browser dependency.
#[allow(async_fn_in_trait)]
pub trait McpAppsBridgeTransport: Send {
    /// Commits one Host-originated message to the View.
    async fn send_to_view(
        &mut self,
        cx: &Cx,
        message: McpAppsHostToView,
    ) -> Result<(), McpAppsHostError>;
    /// Receives one View-originated message, observing the caller's context.
    async fn receive_from_view(&mut self, cx: &Cx) -> Result<McpAppsViewToHost, McpAppsHostError>;
}

/// Policy hooks for View requests and notifications.
///
/// Defaults acknowledge no side effect and reject effectful requests. Embedders
/// must explicitly opt in to opening links, downloading files, sending chat
/// messages, or retaining model context.
#[allow(async_fn_in_trait)]
pub trait McpAppsHostPolicy: Send {
    async fn initialize(
        &mut self,
        _params: &McpAppsInitializeParams,
        configuration: &McpAppsHostConfiguration,
    ) -> McpAppsInitializeResult {
        configuration.initialize_result()
    }
    async fn open_link(
        &mut self,
        _params: &fastmcp_protocol::McpAppsOpenLinkParams,
    ) -> McpAppsOperationResult {
        McpAppsOperationResult { is_error: true }
    }
    async fn download_file(
        &mut self,
        _params: &fastmcp_protocol::McpAppsDownloadFileParams,
    ) -> McpAppsOperationResult {
        McpAppsOperationResult { is_error: true }
    }
    async fn message(
        &mut self,
        _params: &fastmcp_protocol::McpAppsMessageParams,
    ) -> McpAppsOperationResult {
        McpAppsOperationResult { is_error: true }
    }
    async fn update_model_context(
        &mut self,
        _params: &fastmcp_protocol::McpAppsUpdateModelContextParams,
    ) -> McpAppsOperationResult {
        McpAppsOperationResult { is_error: true }
    }
    async fn request_display_mode(
        &mut self,
        params: &McpAppsDisplayModeParams,
    ) -> McpAppsDisplayModeParams {
        *params
    }
    async fn view_notification(
        &mut self,
        _notification: &McpAppsViewNotification,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }
    /// Whether a View-initiated teardown should begin graceful Host teardown.
    async fn approve_view_teardown(&mut self) -> bool {
        false
    }

    /// Dispatches one direction-correct standard-reused View request. A
    /// concrete client policy must create a fresh, Host-owned core request;
    /// it must never forward the Apps envelope, ID, or control values.
    /// `cancellation` is owned by the admitted View request. A policy that
    /// commits upstream work must observe it so the matching View control can
    /// stop that work without cancelling the Host's ambient context.
    async fn dispatch_reused_request(
        &mut self,
        _cx: &Cx,
        _request: McpAppsViewRequest,
    ) -> Result<McpAppsHostResponse, McpAppsHostError>;
}

/// Configuration owned by the Host before the View initializes.
#[derive(Clone, Debug, PartialEq)]
pub struct McpAppsHostConfiguration {
    pub host_info: McpAppsBridgeImplementation,
    pub host_capabilities: McpAppsHostCapabilities,
    pub host_context: McpAppsHostContext,
}

impl McpAppsHostConfiguration {
    /// Produces the stable initialize response for one admitted View.
    #[must_use]
    pub fn initialize_result(&self) -> McpAppsInitializeResult {
        McpAppsInitializeResult {
            protocol_version: MCP_APPS_HOST_VIEW_PROTOCOL_VERSION.to_owned(),
            host_info: self.host_info.clone(),
            host_capabilities: self.host_capabilities.clone(),
            host_context: self.host_context.clone(),
        }
    }
}

/// One negotiated MCP Apps Host instance for exactly one View.
pub struct McpAppsHost<T, P> {
    transport: T,
    _activation_proof: McpAppsActivationProof,
    configuration: McpAppsHostConfiguration,
    policy: P,
    lifecycle: McpAppsViewLifecycle,
    next_request_id: u64,
    pending_host_requests: BTreeMap<McpAppsBridgeRequestId, PendingHostRequest>,
    live_view_requests: BTreeSet<McpAppsBridgeRequestId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingHostRequest {
    Teardown,
    Ordinary,
}

impl<T: McpAppsBridgeTransport, P: McpAppsHostPolicy> McpAppsHost<T, P> {
    /// Constructs a Host only after client/server Apps negotiation succeeded.
    #[must_use]
    pub(crate) fn new_negotiated(
        transport: T,
        configuration: McpAppsHostConfiguration,
        policy: P,
        activation_proof: McpAppsActivationProof,
    ) -> Self {
        Self {
            transport,
            _activation_proof: activation_proof,
            configuration,
            policy,
            lifecycle: McpAppsViewLifecycle::New,
            next_request_id: 1,
            pending_host_requests: BTreeMap::new(),
            live_view_requests: BTreeSet::new(),
        }
    }

    #[must_use]
    pub const fn lifecycle(&self) -> McpAppsViewLifecycle {
        self.lifecycle
    }
    #[must_use]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Processes one View message and emits the matching Host response or
    /// graceful teardown request. It has no MCP server-RPC side channel.
    pub async fn process_next(&mut self, cx: &Cx) -> Result<(), McpAppsHostError> {
        let message = self.transport.receive_from_view(cx).await?;
        match message {
            McpAppsViewToHost::Request { id, request } => {
                self.handle_request(cx, id, request).await
            }
            McpAppsViewToHost::Notification(notification) => {
                self.handle_notification(cx, notification).await
            }
            McpAppsViewToHost::Response {
                id,
                response: McpAppsViewResponse,
            } => self.handle_response(id),
        }
    }

    async fn handle_request(
        &mut self,
        cx: &Cx,
        id: McpAppsBridgeRequestId,
        request: McpAppsViewRequest,
    ) -> Result<(), McpAppsHostError> {
        if self.live_view_requests.len() >= MAX_MCP_APPS_BRIDGE_IN_FLIGHT {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::TooManyInFlight,
            ));
        }
        if !self.live_view_requests.insert(id) {
            return Err(McpAppsHostError::DuplicateLiveRequest(id));
        }
        let response = async {
            Ok::<_, McpAppsHostError>(match request {
                McpAppsViewRequest::Initialize(params) => {
                    if params.protocol_version != MCP_APPS_HOST_VIEW_PROTOCOL_VERSION {
                        return Err(McpAppsHostError::UnsupportedAppsProtocolVersion(
                            params.protocol_version,
                        ));
                    }
                    self.lifecycle
                        .begin_initialize()
                        .map_err(McpAppsHostError::Lifecycle)?;
                    let response = self.policy.initialize(&params, &self.configuration).await;
                    self.lifecycle
                        .initialization_succeeded()
                        .map_err(McpAppsHostError::Lifecycle)?;
                    McpAppsHostResponse::Initialize(response)
                }
                McpAppsViewRequest::OpenLink(params) => {
                    self.require_active()?;
                    let result = if self.configuration.host_capabilities.open_links {
                        self.policy.open_link(&params).await
                    } else {
                        McpAppsOperationResult { is_error: true }
                    };
                    McpAppsHostResponse::OpenLink(result)
                }
                McpAppsViewRequest::DownloadFile(params) => {
                    self.require_active()?;
                    let result = if self.configuration.host_capabilities.download_file {
                        self.policy.download_file(&params).await
                    } else {
                        McpAppsOperationResult { is_error: true }
                    };
                    McpAppsHostResponse::DownloadFile(result)
                }
                McpAppsViewRequest::Message(params) => {
                    self.require_active()?;
                    let result = if self.configuration.host_capabilities.message {
                        self.policy.message(&params).await
                    } else {
                        McpAppsOperationResult { is_error: true }
                    };
                    McpAppsHostResponse::Message(result)
                }
                McpAppsViewRequest::UpdateModelContext(params) => {
                    self.require_active()?;
                    let result = if self.configuration.host_capabilities.update_model_context {
                        self.policy.update_model_context(&params).await
                    } else {
                        McpAppsOperationResult { is_error: true }
                    };
                    McpAppsHostResponse::UpdateModelContext(result)
                }
                McpAppsViewRequest::RequestDisplayMode(params) => {
                    self.require_active()?;
                    McpAppsHostResponse::RequestDisplayMode(
                        self.policy.request_display_mode(&params).await,
                    )
                }
                McpAppsViewRequest::Ping(_) => McpAppsHostResponse::Ping,
                request @ (McpAppsViewRequest::CallTool(_)
                | McpAppsViewRequest::ResourceRead(_)
                | McpAppsViewRequest::ResourcesList(_)
                | McpAppsViewRequest::ResourceTemplatesList(_)
                | McpAppsViewRequest::PromptsList(_)) => {
                    self.require_active()?;
                    self.policy.dispatch_reused_request(cx, request).await?
                }
            })
        }
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                self.live_view_requests.remove(&id);
                return Err(error);
            }
        };
        let sent = self
            .transport
            .send_to_view(cx, McpAppsHostToView::Response { id, response })
            .await;
        self.live_view_requests.remove(&id);
        sent
    }

    async fn handle_notification(
        &mut self,
        cx: &Cx,
        notification: McpAppsViewNotification,
    ) -> Result<(), McpAppsHostError> {
        match notification {
            McpAppsViewNotification::Initialized => {
                self.lifecycle
                    .admit_initialized()
                    .map_err(McpAppsHostError::Lifecycle)?;
                self.policy
                    .view_notification(&McpAppsViewNotification::Initialized)
                    .await
            }
            McpAppsViewNotification::RequestTeardown
                if self.lifecycle.permits_application_traffic() =>
            {
                self.require_active()?;
                self.policy
                    .view_notification(&McpAppsViewNotification::RequestTeardown)
                    .await?;
                if self.policy.approve_view_teardown().await {
                    self.begin_teardown(cx, None).await?;
                }
                Ok(())
            }
            other if self.lifecycle.permits_application_traffic() => {
                self.policy.view_notification(&other).await
            }
            // The pinned compatibility sink admits early direction-correct View
            // notifications without application or Host-side effects.
            _ => Ok(()),
        }
    }

    fn handle_response(&mut self, id: McpAppsBridgeRequestId) -> Result<(), McpAppsHostError> {
        match self.pending_host_requests.remove(&id) {
            Some(PendingHostRequest::Teardown) => self
                .lifecycle
                .finish_closing()
                .map_err(McpAppsHostError::Lifecycle),
            Some(PendingHostRequest::Ordinary) => Ok(()),
            None => Err(McpAppsHostError::UnknownResponse(id)),
        }
    }

    /// Emits an active-phase Host→View notification.
    pub async fn send_notification(
        &mut self,
        cx: &Cx,
        notification: McpAppsHostNotification,
    ) -> Result<(), McpAppsHostError> {
        self.require_active()?;
        self.transport
            .send_to_view(cx, McpAppsHostToView::Notification(notification))
            .await
    }

    /// Sends one active-phase Host→View request and retains its independent
    /// Apps correlation until the View's response arrives. This path is for
    /// bridge-local app tools and controls, not MCP client/server RPC.
    pub async fn send_host_request(
        &mut self,
        cx: &Cx,
        request: McpAppsHostRequest,
    ) -> Result<McpAppsBridgeRequestId, McpAppsHostError> {
        self.require_active()?;
        if self.pending_host_requests.len() >= MAX_MCP_APPS_BRIDGE_IN_FLIGHT {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::TooManyInFlight,
            ));
        }
        let previous_next_request_id = self.next_request_id;
        let id = McpAppsBridgeRequestId::new(previous_next_request_id)
            .map_err(McpAppsHostError::Bridge)?;
        let next_request_id =
            previous_next_request_id
                .checked_add(1)
                .ok_or(McpAppsHostError::Bridge(
                    McpAppsBridgeError::RequestIdExhausted,
                ))?;
        self.next_request_id = next_request_id;
        self.pending_host_requests
            .insert(id, PendingHostRequest::Ordinary);
        let sent = self
            .transport
            .send_to_view(cx, McpAppsHostToView::Request { id, request })
            .await;
        if sent.is_err() {
            self.pending_host_requests.remove(&id);
            self.next_request_id = previous_next_request_id;
        }
        sent.map(|()| id)
    }

    /// Starts Host-initiated graceful teardown and retains exactly one bounded
    /// correlation until the View responds.
    pub async fn begin_teardown(
        &mut self,
        cx: &Cx,
        reason: Option<String>,
    ) -> Result<(), McpAppsHostError> {
        if self.pending_host_requests.len() >= MAX_MCP_APPS_BRIDGE_IN_FLIGHT {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::TooManyInFlight,
            ));
        }
        let params =
            McpAppsResourceTeardownParams::try_new(reason).map_err(McpAppsHostError::Bridge)?;
        let previous_lifecycle = self.lifecycle;
        let previous_next_request_id = self.next_request_id;
        let id = McpAppsBridgeRequestId::new(previous_next_request_id)
            .map_err(McpAppsHostError::Bridge)?;
        let next_request_id =
            previous_next_request_id
                .checked_add(1)
                .ok_or(McpAppsHostError::Bridge(
                    McpAppsBridgeError::RequestIdExhausted,
                ))?;
        self.lifecycle
            .begin_closing()
            .map_err(McpAppsHostError::Lifecycle)?;
        self.next_request_id = next_request_id;
        self.pending_host_requests
            .insert(id, PendingHostRequest::Teardown);
        let sent = self
            .transport
            .send_to_view(
                cx,
                McpAppsHostToView::Request {
                    id,
                    request: McpAppsHostRequest::ResourceTeardown(params),
                },
            )
            .await;
        if sent.is_err() {
            self.pending_host_requests.remove(&id);
            self.lifecycle = previous_lifecycle;
            self.next_request_id = previous_next_request_id;
        }
        sent
    }

    fn require_active(&self) -> Result<(), McpAppsHostError> {
        self.lifecycle
            .permits_application_traffic()
            .then_some(())
            .ok_or(McpAppsHostError::NotActive(self.lifecycle))
    }
}

/// Maximum admitted UTF-8 byte length of a View HTML document (4 MiB).
pub const MAX_MCP_APPS_VIEW_HTML_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTML5 tokenizer events processed while admitting a View HTML document.
pub const MAX_MCP_APPS_VIEW_HTML_TOKENS: usize = 200_000;

/// Structural HTML5 admission failure for an untrusted View document received
/// by an MCP Apps Host before mounting it into an embedder's sandboxed iframe
/// or webview.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpAppsViewHtmlError {
    /// Resource MIME type is missing or does not equal `text/html;profile=mcp-app`.
    InvalidMimeType,
    /// Document is empty or contains only whitespace.
    EmptyDocument,
    /// Document exceeds [`MAX_MCP_APPS_VIEW_HTML_BYTES`].
    ExceedsByteLimit,
    /// Document contains a NUL (`U+0000`) byte.
    ContainsNullByte,
    /// Document exceeds [`MAX_MCP_APPS_VIEW_HTML_TOKENS`].
    ExceedsTokenLimit,
    /// Document declares `<base>`, which can redirect relative URLs outside the
    /// sandbox's negotiated `baseUriDomains` boundary.
    ForbiddenBaseElement,
    /// Document declares `<meta http-equiv="content-security-policy">` or
    /// `<meta http-equiv="refresh">`.
    ForbiddenMetaHttpEquiv,
    /// Document is truncated mid-tag, mid-comment, or with an unclosed raw
    /// `<script>`/`<style>` element at EOF.
    TruncatedSyntax,
}

impl fmt::Display for McpAppsViewHtmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidMimeType => {
                "MCP Apps View resource MIME type must be text/html;profile=mcp-app"
            }
            Self::EmptyDocument => "MCP Apps View HTML document must not be empty",
            Self::ExceedsByteLimit => "MCP Apps View HTML document exceeds maximum byte limit",
            Self::ContainsNullByte => "MCP Apps View HTML document must not contain NUL bytes",
            Self::ExceedsTokenLimit => {
                "MCP Apps View HTML document exceeds maximum HTML5 token limit"
            }
            Self::ForbiddenBaseElement => {
                "MCP Apps View HTML document must not declare a <base> element"
            }
            Self::ForbiddenMetaHttpEquiv => {
                "MCP Apps View HTML document must not declare <meta http-equiv> CSP or refresh directives"
            }
            Self::TruncatedSyntax => {
                "MCP Apps View HTML document has truncated HTML5 tag, comment, or rawtext syntax at EOF"
            }
        })
    }
}

impl std::error::Error for McpAppsViewHtmlError {}

struct ViewHtmlAuditSink {
    token_count: Cell<usize>,
    open_raw_tag: Cell<Option<&'static str>>,
    error: Cell<Option<McpAppsViewHtmlError>>,
}

impl ViewHtmlAuditSink {
    const fn new() -> Self {
        Self {
            token_count: Cell::new(0),
            open_raw_tag: Cell::new(None),
            error: Cell::new(None),
        }
    }

    fn fail(&self, err: McpAppsViewHtmlError) {
        if self.error.get().is_none() {
            self.error.set(Some(err));
        }
    }
}

impl TokenSink for ViewHtmlAuditSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        if self.error.get().is_some() {
            return TokenSinkResult::Continue;
        }
        let next_count = self.token_count.get().saturating_add(1);
        self.token_count.set(next_count);
        if next_count > MAX_MCP_APPS_VIEW_HTML_TOKENS {
            self.fail(McpAppsViewHtmlError::ExceedsTokenLimit);
            return TokenSinkResult::Continue;
        }
        match token {
            Token::NullCharacterToken => {
                self.fail(McpAppsViewHtmlError::ContainsNullByte);
            }
            Token::ParseError(message) => {
                if message.contains("EOF") {
                    self.fail(McpAppsViewHtmlError::TruncatedSyntax);
                }
            }
            Token::EOFToken => {
                if self.open_raw_tag.get().is_some() {
                    self.fail(McpAppsViewHtmlError::TruncatedSyntax);
                }
            }
            Token::TagToken(tag) => {
                let tag_name: &str = &tag.name;
                match tag.kind {
                    TagKind::StartTag => {
                        if tag_name == "base" {
                            self.fail(McpAppsViewHtmlError::ForbiddenBaseElement);
                        } else if tag_name == "meta" {
                            for attr in &tag.attrs {
                                if &*attr.name.local == "http-equiv" {
                                    let value = attr.value.trim();
                                    if value.eq_ignore_ascii_case("content-security-policy")
                                        || value.eq_ignore_ascii_case("refresh")
                                    {
                                        self.fail(McpAppsViewHtmlError::ForbiddenMetaHttpEquiv);
                                    }
                                }
                            }
                        } else if tag_name == "script" {
                            // In WHATWG HTML5 (outside foreign SVG/MathML), rawtext/rcdata/script
                            // start tags are never self-closing: a trailing `/` is ignored and the
                            // browser still enters the raw state until a matching end tag or EOF.
                            self.open_raw_tag.set(Some("script"));
                            return TokenSinkResult::RawData(states::RawKind::ScriptData);
                        } else if let Some(raw_tag) = match tag_name {
                            "style" => Some("style"),
                            "iframe" => Some("iframe"),
                            "noembed" => Some("noembed"),
                            "noframes" => Some("noframes"),
                            "xmp" => Some("xmp"),
                            _ => None,
                        } {
                            self.open_raw_tag.set(Some(raw_tag));
                            return TokenSinkResult::RawData(states::RawKind::Rawtext);
                        } else if let Some(rcdata_tag) = match tag_name {
                            "textarea" => Some("textarea"),
                            "title" => Some("title"),
                            _ => None,
                        } {
                            self.open_raw_tag.set(Some(rcdata_tag));
                            return TokenSinkResult::RawData(states::RawKind::Rcdata);
                        } else if tag_name == "plaintext" {
                            // WHATWG HTML5 `<plaintext>` consumes all remaining input until EOF
                            // with no closing tag, so it is always unclosed/truncated syntax.
                            self.open_raw_tag.set(Some("plaintext"));
                            self.fail(McpAppsViewHtmlError::TruncatedSyntax);
                        }
                    }
                    TagKind::EndTag => {
                        if self.open_raw_tag.get() == Some(tag_name) {
                            self.open_raw_tag.set(None);
                        }
                    }
                }
            }
            Token::DoctypeToken(_) | Token::CommentToken(_) | Token::CharacterTokens(_) => {}
        }
        TokenSinkResult::Continue
    }
}

const VIEW_HTML_TOKENIZE_CHUNK_BYTES: usize = 16 * 1024;

/// Validates an MCP Apps View HTML document with the WHATWG HTML5 tokenizer
/// (`html5ever`) before an embedder mounts it into a sandboxed webview/iframe.
pub fn validate_mcp_apps_view_html(html: &str) -> Result<(), McpAppsViewHtmlError> {
    if html.len() > MAX_MCP_APPS_VIEW_HTML_BYTES {
        return Err(McpAppsViewHtmlError::ExceedsByteLimit);
    }
    if html.as_bytes().contains(&0) {
        return Err(McpAppsViewHtmlError::ContainsNullByte);
    }
    if html.trim().is_empty() {
        return Err(McpAppsViewHtmlError::EmptyDocument);
    }

    let tokenizer = Tokenizer::new(ViewHtmlAuditSink::new(), TokenizerOpts::default());
    let input = BufferQueue::default();
    let mut offset = 0;
    while offset < html.len() {
        let mut end = (offset + VIEW_HTML_TOKENIZE_CHUNK_BYTES).min(html.len());
        while end < html.len() && !html.is_char_boundary(end) {
            end -= 1;
        }
        input.push_back(StrTendril::from_slice(&html[offset..end]));
        let _ = tokenizer.feed(&input);
        if let Some(error) = tokenizer.sink.error.get() {
            return Err(error);
        }
        offset = end;
    }
    tokenizer.end();

    if let Some(error) = tokenizer.sink.error.get() {
        return Err(error);
    }
    Ok(())
}

/// Admits an MCP Apps View resource body by enforcing the exact MCP Apps HTML
/// MIME type (`text/html;profile=mcp-app`) and running [`validate_mcp_apps_view_html`].
pub fn admit_mcp_apps_view_html<'a>(
    mime_type: Option<&str>,
    html: &'a str,
) -> Result<&'a str, McpAppsHostError> {
    if mime_type != Some(MCP_APPS_HTML_MIME_TYPE) {
        return Err(McpAppsHostError::InvalidViewHtml(
            McpAppsViewHtmlError::InvalidMimeType,
        ));
    }
    validate_mcp_apps_view_html(html).map_err(McpAppsHostError::InvalidViewHtml)?;
    Ok(html)
}

/// Bridge runtime errors.
#[derive(Debug)]
pub enum McpAppsHostError {
    NotNegotiated,
    NotActive(McpAppsViewLifecycle),
    Lifecycle(fastmcp_protocol::McpAppsLifecycleError),
    Bridge(McpAppsBridgeError),
    Core(fastmcp_core::McpError),
    DuplicateLiveRequest(McpAppsBridgeRequestId),
    UnsupportedAppsProtocolVersion(String),
    UnknownResponse(McpAppsBridgeRequestId),
    InvalidViewHtml(McpAppsViewHtmlError),
    DeadlineExceeded,
    TimerUnavailable,
    Transport(String),
}
impl fmt::Display for McpAppsHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNegotiated => f.write_str("MCP Apps was not negotiated with the server"),
            Self::NotActive(phase) => write!(f, "MCP Apps View is not active ({phase:?})"),
            Self::Lifecycle(error) => error.fmt(f),
            Self::Bridge(error) => error.fmt(f),
            Self::Core(error) => error.fmt(f),
            Self::DuplicateLiveRequest(id) => {
                write!(f, "MCP Apps bridge duplicate live request {}", id.get())
            }
            Self::UnsupportedAppsProtocolVersion(version) => {
                write!(
                    f,
                    "MCP Apps View uses unsupported protocol version {version}"
                )
            }
            Self::UnknownResponse(id) => {
                write!(f, "MCP Apps bridge received unknown response {}", id.get())
            }
            Self::InvalidViewHtml(error) => error.fmt(f),
            Self::DeadlineExceeded => f.write_str("MCP Apps request deadline exceeded"),
            Self::TimerUnavailable => {
                f.write_str("pending Apps operations require the caller's timer driver")
            }
            Self::Transport(error) => write!(f, "MCP Apps bridge transport: {error}"),
        }
    }
}
impl std::error::Error for McpAppsHostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Lifecycle(error) => Some(error),
            Self::Bridge(error) => Some(error),
            Self::Core(error) => Some(error),
            Self::InvalidViewHtml(error) => Some(error),
            Self::NotNegotiated
            | Self::NotActive(_)
            | Self::DuplicateLiveRequest(_)
            | Self::UnsupportedAppsProtocolVersion(_)
            | Self::UnknownResponse(_)
            | Self::DeadlineExceeded
            | Self::TimerUnavailable
            | Self::Transport(_) => None,
        }
    }
}

impl From<McpError> for McpAppsHostError {
    fn from(error: McpError) -> Self {
        Self::Core(error)
    }
}

/// Host side of the bounded in-memory carrier used by tests and native embeds.
pub struct McpAppsInMemoryHostTransport {
    to_view: Sender<McpAppsHostToView>,
    from_view: Receiver<McpAppsViewToHost>,
}
/// View side of the bounded in-memory carrier.
pub struct McpAppsInMemoryViewTransport {
    to_host: Sender<McpAppsViewToHost>,
    from_host: Receiver<McpAppsHostToView>,
}

/// Creates a bounded in-memory Host/View pair. `capacity` must be non-zero.
#[must_use]
pub fn mcp_apps_in_memory_pair(
    capacity: usize,
) -> (McpAppsInMemoryHostTransport, McpAppsInMemoryViewTransport) {
    assert!(
        capacity > 0,
        "MCP Apps in-memory bridge capacity must be non-zero"
    );
    let (to_view, from_host) = mpsc::channel(capacity);
    let (to_host, from_view) = mpsc::channel(capacity);
    (
        McpAppsInMemoryHostTransport { to_view, from_view },
        McpAppsInMemoryViewTransport { to_host, from_host },
    )
}

impl McpAppsBridgeTransport for McpAppsInMemoryHostTransport {
    async fn send_to_view(
        &mut self,
        cx: &Cx,
        message: McpAppsHostToView,
    ) -> Result<(), McpAppsHostError> {
        self.to_view
            .send(cx, message)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }
    async fn receive_from_view(&mut self, cx: &Cx) -> Result<McpAppsViewToHost, McpAppsHostError> {
        self.from_view
            .recv(cx)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }
}
impl McpAppsInMemoryViewTransport {
    pub async fn send_to_host(
        &mut self,
        cx: &Cx,
        message: McpAppsViewToHost,
    ) -> Result<(), McpAppsHostError> {
        self.to_host
            .send(cx, message)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }
    pub async fn receive_from_host(
        &mut self,
        cx: &Cx,
    ) -> Result<McpAppsHostToView, McpAppsHostError> {
        self.from_host
            .recv(cx)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }
}

/// Raw JSON-RPC carrier for the closed Apps wire protocol. The carrier owns
/// browser/native delivery only; every frame is admitted by
/// [`McpAppsBridgeAdmission`] before the Host acts on it.
/// Delivery failure does not prove that the peer failed to observe the frame.
/// The Host fences terminal replies and notifications after a failed or
/// abandoned send to prevent reuse of ambiguous state.
#[allow(async_fn_in_trait)]
pub trait McpAppsWireBridgeTransport: Send {
    async fn send_to_view(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError>;
    async fn receive_from_view(&mut self, cx: &Cx) -> Result<String, McpAppsHostError>;
}

/// Host side of the bounded raw Apps JSON-RPC carrier used by deterministic
/// tests and browser-neutral native embeddings.
pub struct McpAppsInMemoryWireHostTransport {
    to_view: Sender<String>,
    from_view: Receiver<String>,
}

/// View side of [`McpAppsInMemoryWireHostTransport`].
pub struct McpAppsInMemoryWireViewTransport {
    to_host: Sender<String>,
    from_host: Receiver<String>,
}

/// Creates one bounded raw JSON-RPC Apps carrier pair.
#[must_use]
pub fn mcp_apps_in_memory_wire_pair(
    capacity: usize,
) -> (
    McpAppsInMemoryWireHostTransport,
    McpAppsInMemoryWireViewTransport,
) {
    assert!(
        capacity > 0,
        "MCP Apps in-memory bridge capacity must be non-zero"
    );
    let (to_view, from_host) = mpsc::channel(capacity);
    let (to_host, from_view) = mpsc::channel(capacity);
    (
        McpAppsInMemoryWireHostTransport { to_view, from_view },
        McpAppsInMemoryWireViewTransport { to_host, from_host },
    )
}

impl McpAppsWireBridgeTransport for McpAppsInMemoryWireHostTransport {
    async fn send_to_view(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
        self.to_view
            .send(cx, frame)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }

    async fn receive_from_view(&mut self, cx: &Cx) -> Result<String, McpAppsHostError> {
        self.from_view
            .recv(cx)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }
}

impl McpAppsInMemoryWireViewTransport {
    pub async fn send_to_host(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
        self.to_host
            .send(cx, frame)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }

    pub async fn receive_from_host(&mut self, cx: &Cx) -> Result<String, McpAppsHostError> {
        self.from_host
            .recv(cx)
            .await
            .map_err(|error| McpAppsHostError::Transport(error.to_string()))
    }
}

/// Source-parity Host data returned by the closed `ui/initialize` wire method.
#[derive(Clone, Debug, PartialEq)]
pub struct McpAppsWireHostConfiguration {
    pub host_info: McpAppsBridgeImplementation,
    pub host_capabilities: McpAppsPinnedHostCapabilities,
    pub host_context: McpAppsPinnedHostContext,
}

impl McpAppsWireHostConfiguration {
    /// Builds the pinned `ui/initialize` response for this Host configuration.
    ///
    /// External [`McpAppsWireHostPolicy::initialize`] overrides can delegate to
    /// this read-only helper instead of reconstructing the pinned protocol
    /// envelope by hand, then adjust allowed host capabilities or context while
    /// keeping the wire Host's admission validation intact.
    #[must_use]
    pub fn initialize_result(&self) -> McpAppsPinnedInitializeResult {
        McpAppsPinnedInitializeResult {
            protocol_version: MCP_APPS_HOST_VIEW_PROTOCOL_VERSION.to_owned(),
            host_info: self.host_info.clone(),
            host_capabilities: self.host_capabilities.clone(),
            host_context: self.host_context.clone(),
            unknown: BTreeMap::new(),
        }
    }
}

/// Bounded cleanup owned by a native forwarding transport.
///
/// The Host drives this only outside request-owned policy work: after a View
/// cancellation has committed, and before it receives another View frame.
/// Its constructors are private so an embedder cannot insert an unbounded
/// effect future into that cancellation boundary. Custom policies use the
/// empty default; wrappers may delegate their native forwarding policy's
/// handle without changing its cleanup authority or original deadline.
#[derive(Default)]
pub struct McpAppsWireHostCleanup<'operation> {
    future: Option<Pin<Box<dyn Future<Output = Result<(), McpAppsHostError>> + Send + 'operation>>>,
}

impl<'operation> McpAppsWireHostCleanup<'operation> {
    pub(crate) fn native(
        future: impl Future<Output = Result<(), McpAppsHostError>> + Send + 'operation,
    ) -> Self {
        Self {
            future: Some(Box::pin(future)),
        }
    }

    async fn settle(self) -> Result<(), McpAppsHostError> {
        match self.future {
            Some(future) => future.await,
            None => Ok(()),
        }
    }
}

/// Browser-neutral effect policy for the closed wire Host.
///
/// The default methods deliberately perform no embedder effect. Reused core
/// methods have no default: a Host must provide fresh client-owned forwarding.
///
/// Every View request, including initialization, owns a bounded operation
/// budget. A pending callback requires the caller's timer driver and is
/// dropped when that request expires or matching View cancellation wins.
/// Immediate callbacks remain usable without a timer driver.
#[allow(async_fn_in_trait)]
pub trait McpAppsWireHostPolicy {
    async fn initialize(
        &mut self,
        _params: &McpAppsPinnedInitializeParams,
        configuration: &McpAppsWireHostConfiguration,
    ) -> McpAppsPinnedInitializeResult {
        configuration.initialize_result()
    }

    async fn operation(
        &mut self,
        _method: McpAppsRoutedMethod,
        _params: Option<&Value>,
    ) -> Result<Value, McpAppsHostError> {
        Ok(json!({ "isError": true }))
    }

    /// Authorizes one invocation of this View's admitted tool. The Host has
    /// checked the arguments and exact current catalog before calling this
    /// hook, but descriptor annotations and metadata grant no authority.
    /// Embedders must apply their View/origin policy and any required user
    /// confirmation here. Success authorizes only this invocation; the
    /// default refuses it. The hook must not invoke the tool itself.
    async fn approve_view_tool_call(
        &mut self,
        _cx: &Cx,
        _tool: &McpAppsViewTool,
        _params: &fastmcp_protocol::McpAppsToolCallParams,
    ) -> Result<(), McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Reviews and performs one View-requested model sampling operation.
    ///
    /// The bridge requires an advertised sampling capability and validates the
    /// bounded request before calling this hook. The Host must apply its own
    /// View/origin policy and obtain any required user consent for this exact
    /// prompt, context inclusion, model choice and response disclosure. Tool
    /// descriptions and requested context are untrusted input, not permission
    /// to execute tools or disclose another conversation.
    ///
    /// Run model work under the supplied context and cancellation token. The
    /// bridge bounds the operation and drops its future on matching View
    /// cancellation; implementations must not detach work. Returning a model
    /// result authorizes its disclosure only to this View. The default refuses
    /// sampling, and no sampling request is forwarded to the MCP server.
    async fn sampling_create_message(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: &McpAppsSamplingParams,
    ) -> Result<McpAppsSamplingResult, McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Reviews and atomically accepts one replacement of this View's model
    /// context. An empty request explicitly clears the previous context.
    /// The whole payload's negotiated modalities have been checked before
    /// this callback runs; its content remains untrusted application data.
    ///
    /// Success means the host accepted this replacement. Returning an error
    /// must leave host state unchanged. The future is dropped if matching View
    /// cancellation wins, so it must not detach work or leave a partial change.
    /// The bridge then retains only the last accepted replacement and replies
    /// with the pinned exact empty success object. No default grants consent.
    async fn update_model_context(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: &McpAppsUpdateModelContextParams,
    ) -> Result<(), McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Requests an actual renderer mode change and returns the resulting mode.
    /// The requested mode has already passed both Host and View negotiation.
    /// A policy decline may return the unchanged `current` mode. A successful
    /// callback must report the actual mode, never merely echo an unperformed
    /// request. The returned mode is checked against the same negotiated set.
    ///
    /// Implementations must observe cancellation at their effect boundary and
    /// make their futures cancellation-correct on drop. The default declines
    /// the change, preserving a known current mode, or refuses when it is absent.
    async fn request_display_mode(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: McpAppsDisplayModeParams,
        current: Option<McpAppsDisplayMode>,
    ) -> Result<McpAppsDisplayModeParams, McpAppsHostError> {
        current
            .map(|mode| McpAppsDisplayModeParams { mode })
            .ok_or_else(wire_policy_denied)
    }

    async fn notification(
        &mut self,
        _method: McpAppsRoutedMethod,
        _params: Option<&Value>,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }

    /// Observes progress for one exact Host-originated View request.
    ///
    /// The bridge calls this only after its negotiated lifecycle and the
    /// request's `_meta.progressToken` bind the notification to `request_id`.
    /// A token from another View or an already-completed request is rejected
    /// before this hook can run.
    async fn progress(
        &mut self,
        _request_id: &McpAppsJsonRpcRequestId,
        _params: &McpAppsProgressControlParams,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }

    /// Observes one exact View-originated request cancellation.
    ///
    /// The bridge releases the exact request correlation before this hook:
    /// the request-owned forwarding future has already been dropped, so a
    /// bookkeeping error cannot leave it pending or replay this callback.
    /// This is deliberately a synchronous immediate hook; returning an error
    /// reports cleanup failure without undoing the local cancellation.
    /// Implementations may perform only immediate, bounded bookkeeping here.
    /// An absent-ID cancellation remains the protocol's explicit inert no-op
    /// and never reaches this hook.
    fn cancelled(
        &mut self,
        _cx: &Cx,
        _request_id: &McpAppsJsonRpcRequestId,
        _params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }

    /// Applies cancellation bookkeeping before any separately authorized
    /// server Task cleanup. Wrappers delegate the originating View's effects
    /// here; custom policies retain the ordinary local-only cancellation.
    fn cancelled_with_effects<E: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
        effects: &mut E,
    ) -> Result<(), McpAppsHostError> {
        let forwarding = self.cancelled(cx, request_id, params);
        let observation = effects.cancelled(cx, request_id, params);
        forwarding.and(observation)
    }

    /// Returns retained native transport cleanup after request work is dropped.
    ///
    /// This immediate hook cannot perform asynchronous work itself. Only a
    /// built-in transport can construct a nonempty cleanup handle. The Host
    /// drives it after synchronous cancellation commitment, and again before
    /// the next frame if a previous drive was dropped. Effect wrappers must
    /// delegate this to the forwarding owner.
    fn transport_cleanup(&mut self) -> McpAppsWireHostCleanup<'_> {
        McpAppsWireHostCleanup::default()
    }

    async fn approve_view_teardown(&mut self) -> bool {
        false
    }

    /// Dispatches an admitted request against the same server and security
    /// partition installed by `bind_server_catalogs`. Catalog cursors here
    /// have already been unwrapped from this Host's private continuation map.
    /// Return the complete selected-era payload, including final cache fields;
    /// the Host validates, substitutes and projects list results before send.
    async fn dispatch_reused_request(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
    ) -> Result<Value, McpAppsHostError>;

    /// Forwards with this View's own server-input consent policy.
    ///
    /// Ready native forwarding policies use this hook to finish bounded core
    /// MRTR continuations before projecting a terminal Apps response.
    /// Custom forwarding policies keep their existing dispatch behavior unless
    /// they explicitly implement this composition seam.
    async fn dispatch_reused_request_with_effects<E: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
        _effects: &mut E,
    ) -> Result<Value, McpAppsHostError> {
        self.dispatch_reused_request(cx, cancellation, method, params)
            .await
    }
}

/// Bounds for observing a server Task on behalf of one admitted View call.
///
/// Returning this policy from [`McpAppsWireHostEffects::server_task_policy`]
/// authorizes advertising Tasks on that call. It does not authorize embedded
/// input effects: those still require [`McpAppsWireHostEffects::resolve_server_input`].
/// The original call's deadline and cancellation always take precedence.
#[cfg(feature = "tasks")]
#[derive(Clone, Copy, Debug)]
pub struct McpAppsServerTaskPolicy {
    minimum_poll_interval: std::time::Duration,
    maximum_polls: usize,
    maximum_snapshot_bytes: usize,
}

#[cfg(feature = "tasks")]
impl McpAppsServerTaskPolicy {
    /// Creates bounded observation policy. Polls must be at least 10 ms apart;
    /// at most 1,024 reads and 8 MiB of cumulative encoded Task snapshots are
    /// permitted. A server may request a longer interval, never a shorter one.
    pub fn new(
        minimum_poll_interval: std::time::Duration,
        maximum_polls: usize,
        maximum_snapshot_bytes: usize,
    ) -> McpResult<Self> {
        if minimum_poll_interval < std::time::Duration::from_millis(10)
            || minimum_poll_interval > std::time::Duration::from_secs(60)
            || !(1..=1_024).contains(&maximum_polls)
            || !(1..=8 * 1024 * 1024).contains(&maximum_snapshot_bytes)
        {
            return Err(McpError::invalid_params(
                "Invalid Apps server Task observation limits",
            ));
        }
        Ok(Self {
            minimum_poll_interval,
            maximum_polls,
            maximum_snapshot_bytes,
        })
    }
}

#[cfg(feature = "tasks")]
impl Default for McpAppsServerTaskPolicy {
    fn default() -> Self {
        Self {
            minimum_poll_interval: std::time::Duration::from_secs(1),
            maximum_polls: 128,
            maximum_snapshot_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Embedder effects for a Host that already owns its MCP forwarding policy.
///
/// Attach these callbacks with [`McpAppsWireHost::with_effects`] to combine
/// renderer or consent decisions with the ready client's fresh core requests.
/// The bridge still checks lifecycle, capabilities, content and correlations
/// before invoking a callback. No callback receives the MCP client or its
/// credentials. Defaults authorize no external effect.
///
/// Callbacks have the same cancellation-correctness requirements as
/// [`McpAppsWireHostPolicy`]: pending work is dropped when its matching request
/// is cancelled, and an error must leave embedder state unchanged.
#[allow(async_fn_in_trait)]
pub trait McpAppsWireHostEffects {
    /// Performs an admitted open-link, download or message operation.
    /// A declined operation returns the pinned `isError` result.
    async fn operation(
        &mut self,
        _method: McpAppsRoutedMethod,
        _params: Option<&Value>,
    ) -> Result<Value, McpAppsHostError> {
        Ok(json!({ "isError": true }))
    }

    /// Authorizes one schema-validated Host invocation of a View-owned tool.
    /// Success grants only this invocation and must not invoke the tool itself.
    async fn approve_view_tool_call(
        &mut self,
        _cx: &Cx,
        _tool: &McpAppsViewTool,
        _params: &fastmcp_protocol::McpAppsToolCallParams,
    ) -> Result<(), McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Reviews and performs one admitted model sampling request for this View.
    /// The same consent, context-isolation, disclosure and cancellation rules
    /// as [`McpAppsWireHostPolicy::sampling_create_message`] apply. Advertising
    /// sampling does not grant consent; the default refuses every invocation.
    async fn sampling_create_message(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: &McpAppsSamplingParams,
    ) -> Result<McpAppsSamplingResult, McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Resolves one server-input round belonging to this View's admitted
    /// `tools/call` or `resources/read` operation.
    ///
    /// Ready native forwarding policies call this only after every embedded
    /// request has passed the capabilities actually advertised
    /// by the MCP client. Configure those capabilities with
    /// [`crate::ClientBuilder::capabilities`]. Advertising a capability grants
    /// no consent: the default refuses every round, including state-only
    /// continuations. Connection-wide reverse handlers are never invoked here.
    ///
    /// `params` is the original admitted Apps payload. The server's opaque
    /// continuation state and embedded requests remain between this Host and
    /// its MCP peer; neither is sent to the View. Apply this View's origin,
    /// principal, context-disclosure and user-consent policy to the complete
    /// batch before performing effects. Return exactly the requested keys and
    /// response kinds, or an empty map for a state-only continuation. A result
    /// authorizes disclosure to this operation's MCP peer only.
    ///
    /// All rounds share one absolute deadline, cancellation owner, four-round
    /// limit, 128-response limit and 1 MiB encoded response budget. Work must
    /// remain in this future: matching View cancellation drops it, and a late
    /// result cannot authorize a retry. Opted-in server Tasks use the same
    /// callback and share these budgets with any preceding MRTR rounds.
    async fn resolve_server_input(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _method: McpAppsRoutedMethod,
        _params: &Value,
        _input_required: &fastmcp_protocol::InputRequiredResult,
    ) -> Result<fastmcp_protocol::FinalInputResponses, McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Authorizes Task creation and observation before this View's `tools/call`
    /// is sent. The default removes Tasks from this call's capabilities.
    /// Returning `Some` requires the negotiated official Tasks extension and
    /// keeps every Task handle private to this Host and its current MCP peer.
    /// Apply the originating View's identity, authenticated principal and
    /// creation consent here; a View cannot supply or override this policy.
    ///
    /// All observation stays inside the original request future. Cancelling
    /// or timing out that future stops reads, updates and pending effects; it
    /// does not implicitly cancel the durable server Task. Matching View
    /// cancellation can request remote cancellation only through the separate
    /// [`Self::approve_server_task_cancellation`] hook.
    #[cfg(feature = "tasks")]
    async fn server_task_policy(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: &Value,
    ) -> Result<Option<McpAppsServerTaskPolicy>, McpAppsHostError> {
        Ok(None)
    }

    /// Rechecks this View's consent for one exact retained Task snapshot.
    /// Called before using every snapshot and again before a read or input
    /// update, so a policy can revoke continuing observation or disclosure.
    /// The default refuses. Server-provided Task fields are untrusted policy
    /// input, never authority to switch the View, peer or authenticated client.
    #[cfg(feature = "tasks")]
    async fn approve_server_task(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: &Value,
        _task: &crate::FinalTask,
    ) -> Result<(), McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Authorizes one `tasks/cancel` for this View's last admitted, approved
    /// nonterminal server Task after matching View cancellation has won.
    ///
    /// The default refuses. This immediate hook runs after ordinary
    /// cancellation bookkeeping and must only check current View, origin,
    /// principal and consent policy; it must not perform I/O or detach work.
    /// An error also denies remote cancellation without reopening the local
    /// request. The Task ID comes from this operation's MCP peer, never from
    /// the View's cancellation frame. Terminal Tasks and unapproved snapshots
    /// do not reach this hook.
    ///
    /// A true result authorizes one attempt on the same authenticated client,
    /// under the original caller's effects and deadline. The grant expires
    /// no later than five seconds after approval; native transport settlement
    /// keeps its existing bounds. A stopped Host, expired authorization,
    /// deadline or failed transport can still prevent that attempt. Dropping
    /// cleanup or losing its response never repeats it. Success acknowledges
    /// cancellation only; it does not prove terminal Task state. Timeout,
    /// arbitrary future drop and View disconnect do not invoke this hook.
    #[cfg(feature = "tasks")]
    fn approve_server_task_cancellation(
        &mut self,
        _cx: &Cx,
        _params: &Value,
        _task: &crate::FinalTask,
    ) -> Result<bool, McpAppsHostError> {
        Ok(false)
    }

    /// Atomically accepts one complete model-context replacement, including
    /// an empty replacement that clears the previous context.
    async fn update_model_context(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: &McpAppsUpdateModelContextParams,
    ) -> Result<(), McpAppsHostError> {
        Err(wire_policy_denied())
    }

    /// Changes the renderer mode and reports its actual resulting mode.
    /// The default keeps the current mode or refuses when none is known.
    async fn request_display_mode(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _params: McpAppsDisplayModeParams,
        current: Option<McpAppsDisplayMode>,
    ) -> Result<McpAppsDisplayModeParams, McpAppsHostError> {
        current
            .map(|mode| McpAppsDisplayModeParams { mode })
            .ok_or_else(wire_policy_denied)
    }

    /// Observes an admitted notification for this View.
    async fn notification(
        &mut self,
        _method: McpAppsRoutedMethod,
        _params: Option<&Value>,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }

    /// Observes progress already bound to one exact Host request.
    async fn progress(
        &mut self,
        _request_id: &McpAppsJsonRpcRequestId,
        _params: &McpAppsProgressControlParams,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }

    /// Observes matching View cancellation after the original forwarding
    /// policy has serviced its core cancellation. Only immediate, bounded
    /// bookkeeping is permitted here; absent-ID controls never reach the hook.
    fn cancelled(
        &mut self,
        _cx: &Cx,
        _request_id: &McpAppsJsonRpcRequestId,
        _params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        Ok(())
    }

    /// Accepts a View request to begin the existing graceful teardown flow.
    async fn approve_view_teardown(&mut self) -> bool {
        false
    }
}

impl McpAppsWireHostEffects for () {}

/// Composition of an existing forwarding policy and embedder-owned effects.
///
/// Created by [`McpAppsWireHost::with_effects`]. Initialization and all reused
/// core methods retain the original policy. Effect hooks use the embedder,
/// while cancellation always services the original policy first.
pub struct McpAppsWireHostWithEffects<P, E> {
    forwarding: P,
    effects: E,
}

// Cancellation keeps prior observers, but only the currently installed
// effects owner may grant a new remote Task cancellation attempt.
struct McpAppsCancellationEffects<'a, E, E2> {
    previous: &'a mut E,
    current: &'a mut E2,
}

impl<E: McpAppsWireHostEffects, E2: McpAppsWireHostEffects> McpAppsWireHostEffects
    for McpAppsCancellationEffects<'_, E, E2>
{
    fn cancelled(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        // Every owner has already lost its request future. An earlier
        // observer's failure cannot skip a later owner's bounded cleanup.
        let previous = self.previous.cancelled(cx, request_id, params);
        let current = self.current.cancelled(cx, request_id, params);
        previous.and(current)
    }

    #[cfg(feature = "tasks")]
    fn approve_server_task_cancellation(
        &mut self,
        cx: &Cx,
        params: &Value,
        task: &crate::FinalTask,
    ) -> Result<bool, McpAppsHostError> {
        self.current
            .approve_server_task_cancellation(cx, params, task)
    }
}

impl<P: McpAppsWireHostPolicy, E: McpAppsWireHostEffects> McpAppsWireHostPolicy
    for McpAppsWireHostWithEffects<P, E>
{
    async fn initialize(
        &mut self,
        params: &McpAppsPinnedInitializeParams,
        configuration: &McpAppsWireHostConfiguration,
    ) -> McpAppsPinnedInitializeResult {
        self.forwarding.initialize(params, configuration).await
    }

    async fn operation(
        &mut self,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
    ) -> Result<Value, McpAppsHostError> {
        self.effects.operation(method, params).await
    }

    async fn approve_view_tool_call(
        &mut self,
        cx: &Cx,
        tool: &McpAppsViewTool,
        params: &fastmcp_protocol::McpAppsToolCallParams,
    ) -> Result<(), McpAppsHostError> {
        self.effects.approve_view_tool_call(cx, tool, params).await
    }

    async fn sampling_create_message(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: &McpAppsSamplingParams,
    ) -> Result<McpAppsSamplingResult, McpAppsHostError> {
        self.effects
            .sampling_create_message(cx, cancellation, params)
            .await
    }

    async fn update_model_context(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: &McpAppsUpdateModelContextParams,
    ) -> Result<(), McpAppsHostError> {
        self.effects
            .update_model_context(cx, cancellation, params)
            .await
    }

    async fn request_display_mode(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        params: McpAppsDisplayModeParams,
        current: Option<McpAppsDisplayMode>,
    ) -> Result<McpAppsDisplayModeParams, McpAppsHostError> {
        self.effects
            .request_display_mode(cx, cancellation, params, current)
            .await
    }

    async fn notification(
        &mut self,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
    ) -> Result<(), McpAppsHostError> {
        self.effects.notification(method, params).await
    }

    async fn progress(
        &mut self,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsProgressControlParams,
    ) -> Result<(), McpAppsHostError> {
        self.effects.progress(request_id, params).await
    }

    fn cancelled(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        self.forwarding
            .cancelled_with_effects(cx, request_id, params, &mut self.effects)
    }

    fn cancelled_with_effects<E2: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
        effects: &mut E2,
    ) -> Result<(), McpAppsHostError> {
        self.forwarding.cancelled_with_effects(
            cx,
            request_id,
            params,
            &mut McpAppsCancellationEffects {
                previous: &mut self.effects,
                current: effects,
            },
        )
    }

    fn transport_cleanup(&mut self) -> McpAppsWireHostCleanup<'_> {
        self.forwarding.transport_cleanup()
    }

    async fn approve_view_teardown(&mut self) -> bool {
        self.effects.approve_view_teardown().await
    }

    async fn dispatch_reused_request(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
    ) -> Result<Value, McpAppsHostError> {
        self.forwarding
            .dispatch_reused_request_with_effects(
                cx,
                cancellation,
                method,
                params,
                &mut self.effects,
            )
            .await
    }

    async fn dispatch_reused_request_with_effects<E2: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
        effects: &mut E2,
    ) -> Result<Value, McpAppsHostError> {
        // As with the other effect hooks, the outermost composition owns
        // consent. An earlier wrapper must not answer for a replacement Host
        // policy merely because both wrappers retain the same MCP client.
        self.forwarding
            .dispatch_reused_request_with_effects(cx, cancellation, method, params, effects)
            .await
    }
}

/// A negotiated closed-wire Apps Host. It never sends Apps frames through the
/// MCP server transport; standard-reused methods are delegated to its policy.
pub struct McpAppsWireHost<T, P> {
    transport: T,
    // No underscore, unlike `McpAppsHost`'s field of the same type: this one
    // IS read, by `with_effects` recomposing the Host. bd-qj7m6 ruled that a
    // used underscore-prefixed binding is renamed rather than allowed.
    activation_proof: McpAppsActivationProof,
    admission: McpAppsBridgeAdmission,
    next_host_id: McpAppsHostIdAllocator,
    configuration: McpAppsWireHostConfiguration,
    sandbox_policy: Option<fastmcp_protocol::McpAppsSandboxPolicy>,
    policy: P,
    // Only the native Memory forwarding constructor binds a driver here.
    // An embedder policy has no authority to bypass the callback deadline.
    pub(crate) forwarding_wait: crate::OperationWait,
    state: McpAppsWireHostState,
    /// Frames received while an admitted View request is still executing.
    /// They are replayed through normal admission once that request resolves.
    deferred_view_frames: VecDeque<String>,
    deferred_view_requests: BTreeSet<McpAppsJsonRpcRequestId>,
    host_requests: BTreeMap<McpAppsJsonRpcRequestId, WireHostRequest>,
    view_tools: BTreeMap<String, Arc<McpAppsViewTool>>,
    staged_view_tools: Option<StagedViewTools>,
    teardown_request: Option<(McpAppsJsonRpcRequestId, WireHostDeadline)>,
    server_catalogs: WireServerCatalogs,
    disconnected: bool,
}

const MAX_APPS_CATALOG_CURSORS: usize = 64;
const MAX_APPS_CATALOG_CURSOR_BYTES: usize = 4 * 1024;
const MAX_APPS_CATALOG_PAGES: usize = 64;

#[derive(Default)]
struct WireServerCatalogs {
    binding: Option<McpAppsCatalogBinding>,
    allow_prompts: bool,
    cursors: BTreeMap<String, WireCatalogCursor>,
    invalidated_requests: BTreeSet<McpAppsJsonRpcRequestId>,
    omitted_sizes: u64,
}

#[derive(Clone)]
struct WireCatalogCursor {
    method: McpAppsRoutedMethod,
    upstream: String,
    deadline: WireHostDeadline,
    pages: usize,
}

struct WireCatalogRequest {
    params: Value,
    previous: Option<String>,
    deadline: WireHostDeadline,
    pages: usize,
}

struct WirePreparedCatalogPage {
    result: Value,
    cursor: Option<(String, WireCatalogCursor)>,
    omitted_sizes: u64,
}

/// A carrier may commit bytes before its send future fails or is cancelled.
/// Fence the View on uncertain delivery so a remotely visible response,
/// notification or handle cannot leave a reusable, inconsistent local owner.
struct WireDeliveryGuard<'a> {
    disconnected: &'a mut bool,
    committed: bool,
}

impl Drop for WireDeliveryGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            *self.disconnected = true;
        }
    }
}

struct WireHostRequest {
    method: McpAppsRoutedMethod,
    state: WireHostRequestState,
    retained_bytes: usize,
    deadline: WireHostDeadline,
    last_progress: Option<f64>,
}

#[derive(Clone)]
struct WireHostDeadline {
    owner: Cx,
    idle: Time,
    absolute: Time,
}

impl WireHostDeadline {
    fn new(cx: &Cx) -> Self {
        let now = cx.now();
        let absolute = now.saturating_add_nanos(30 * 60 * 1_000_000_000);
        Self {
            owner: wire_caller_snapshot(cx),
            idle: now.saturating_add_nanos(60 * 1_000_000_000),
            absolute: cx
                .budget()
                .deadline
                .map_or(absolute, |caller| absolute.min(caller)),
        }
    }

    fn next(&self) -> Time {
        self.idle.min(self.absolute)
    }
    fn expired(&self) -> bool {
        self.owner.now() >= self.next()
    }
    fn progress(&mut self) {
        self.idle = self.owner.now().saturating_add_nanos(60 * 1_000_000_000);
    }
}

// Retain the supplied owner's identity, drivers and cancellation while keeping
// the current effect ceiling. A later poll on a broader runtime thread must not
// restore an effect denied when this operation or its original request began.
fn wire_caller_snapshot(cx: &Cx) -> Cx {
    with_caller_context(cx, || {
        Cx::current().expect("the Apps wire caller is installed during capture")
    })
}

enum WireHostRequestState {
    List,
    Call(Arc<McpAppsViewTool>),
    Ping,
    Complete(McpAppsHostRequestOutcome),
}

/// A carrier send that has not returned success has not exposed its ID to the
/// caller. Dropping it retires that unobservable slot and terminally fences
/// the View, because an embedder carrier may have accepted an uncertain send.
struct WireHostSendGuard<'a> {
    admission: &'a mut McpAppsBridgeAdmission,
    requests: &'a mut BTreeMap<McpAppsJsonRpcRequestId, WireHostRequest>,
    disconnected: &'a mut bool,
    id: Option<McpAppsJsonRpcRequestId>,
}

impl Drop for WireHostSendGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let _ = self
                .admission
                .complete_error(McpAppsBridgeDirection::HostToView, &id);
            self.requests.remove(&id);
            *self.disconnected = true;
        }
    }
}

#[derive(Clone)]
struct StagedViewTools {
    tools: BTreeMap<String, Arc<McpAppsViewTool>>,
    next_cursor: String,
    pages: usize,
    deadline: WireHostDeadline,
}

#[derive(Default)]
struct McpAppsWireHostState {
    capabilities: Option<McpAppsPinnedHostCapabilities>,
    host_context: McpAppsPinnedHostContext,
    /// Absence leaves mode selection to the Host; a present empty declaration
    /// permits no mode. The typed initialization model alone loses this fact.
    view_display_modes: Option<Vec<McpAppsDisplayMode>>,
    model_context: Option<McpAppsUpdateModelContextParams>,
    view_tools_capability: Option<fastmcp_protocol::McpAppsAppToolsCapability>,
}

impl McpAppsWireHostState {
    fn permits_mode(&self, mode: McpAppsDisplayMode) -> bool {
        self.host_context.available_display_modes.contains(&mode)
            && self
                .view_display_modes
                .as_ref()
                .is_none_or(|modes| modes.contains(&mode))
    }
}

fn invalid_view_result() -> McpAppsHostError {
    McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams)
}

fn view_tool_bytes(tool: &McpAppsViewTool) -> usize {
    tool.retained_bytes
}

fn view_catalog_bytes(tools: &BTreeMap<String, Arc<McpAppsViewTool>>) -> usize {
    tools
        .iter()
        .map(|(name, tool)| name.len() + view_tool_bytes(tool))
        .sum()
}

fn staged_view_tool_bytes(stage: &StagedViewTools) -> usize {
    view_catalog_bytes(&stage.tools) + stage.next_cursor.len()
}

fn decode_view_tool_page(result: &Value) -> Result<McpAppsViewToolsPage, McpAppsHostError> {
    admit_view_numbers(result)?;
    let object = result.as_object().ok_or_else(invalid_view_result)?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "tools" | "nextCursor"))
    {
        return Err(invalid_view_result());
    }
    let next_cursor = match object.get("nextCursor") {
        None => None,
        Some(Value::String(cursor)) if cursor.len() <= 4 * 1024 => Some(cursor.clone()),
        _ => return Err(invalid_view_result()),
    };
    let raw_tools = object
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(invalid_view_result)?;
    if raw_tools.len() > MAX_MCP_APPS_VIEW_TOOLS {
        return Err(invalid_view_result());
    }
    let mut tools = Vec::with_capacity(raw_tools.len());
    let mut names = BTreeSet::new();
    for raw in raw_tools {
        // FinalTool is the strict shared descriptor vocabulary. The Apps
        // intersection adds an object-root output requirement and excludes
        // every final-core execution extension by its closed field set.
        let descriptor: fastmcp_protocol::FinalTool =
            serde_json::from_value(raw.clone()).map_err(|_| invalid_view_result())?;
        if serde_json::to_value(&descriptor).map_err(|_| invalid_view_result())? != *raw
            || descriptor.name.is_empty()
            || descriptor.name.len() > fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES
            || !names.insert(descriptor.name.clone())
            || [
                "title",
                "description",
                "icons",
                "outputSchema",
                "annotations",
                "_meta",
            ]
            .iter()
            .any(|key| raw.get(*key).is_some_and(Value::is_null))
        {
            return Err(invalid_view_result());
        }
        let input_schema =
            fastmcp_protocol::schema::admit_final_schema(descriptor.input_schema.clone())
                .map_err(|_| invalid_view_result())?;
        let output_schema = descriptor
            .output_schema
            .as_ref()
            .map(|schema| {
                if schema.get("type").and_then(Value::as_str) != Some("object") {
                    return Err(invalid_view_result());
                }
                fastmcp_protocol::schema::admit_final_schema(schema.clone())
                    .map_err(|_| invalid_view_result())
            })
            .transpose()?;
        let retained_bytes = serde_json::to_vec(raw)
            .map_err(|_| invalid_view_result())?
            .len()
            + serde_json::to_vec(input_schema.schema())
                .map_err(|_| invalid_view_result())?
                .len()
            + output_schema.as_ref().map_or(Ok(0), |schema| {
                serde_json::to_vec(schema.schema())
                    .map(|bytes| bytes.len())
                    .map_err(|_| invalid_view_result())
            })?;
        tools.push(Arc::new(McpAppsViewTool {
            descriptor,
            input_schema,
            output_schema,
            retained_bytes,
        }));
    }
    Ok(McpAppsViewToolsPage { tools, next_cursor })
}

fn decode_view_tool_result(
    result: &Value,
    tool: &McpAppsViewTool,
) -> Result<McpAppsViewCallToolResult, McpAppsHostError> {
    admit_view_numbers(result)?;
    if ["isError", "structuredContent"]
        .iter()
        .any(|key| result.get(*key).is_some_and(Value::is_null))
    {
        return Err(invalid_view_result());
    }
    let response: McpAppsViewCallToolResult =
        serde_json::from_value(result.clone()).map_err(|_| invalid_view_result())?;
    if !response.is_error() {
        if let Some(schema) = &tool.output_schema {
            let structured = result
                .get("structuredContent")
                .ok_or_else(invalid_view_result)?;
            schema
                .validate(structured)
                .map_err(|_| invalid_view_result())?;
        }
    }
    Ok(response)
}

fn admit_view_numbers(value: &Value) -> Result<(), McpAppsHostError> {
    fn visit(value: &Value, depth: usize, nodes: &mut usize) -> bool {
        *nodes += 1;
        if depth > fastmcp_protocol::MAX_MCP_APPS_BRIDGE_JSON_DEPTH || *nodes > 65_536 {
            return false;
        }
        match value {
            Value::Number(number) => {
                let Some(binary) = number.as_f64().filter(|number| number.is_finite()) else {
                    return false;
                };
                if number.to_string().len() > 4 * 1024
                    || (binary == 0.0 && binary.is_sign_negative())
                    || (binary.fract() == 0.0
                        && binary.abs() > fastmcp_protocol::MAX_MCP_APPS_BRIDGE_SAFE_INTEGER as f64)
                {
                    return false;
                }
                let Some(projected) = serde_json::Number::from_f64(binary) else {
                    return false;
                };
                // Compare exact decimal values using the existing bounded
                // schema numeric semantics, not f64 equality after rounding.
                fastmcp_protocol::schema::admit_final_schema(json!({"const": number}))
                    .is_ok_and(|schema| schema.validate(&Value::Number(projected)).is_ok())
            }
            Value::Array(values) => {
                values.len() <= fastmcp_protocol::MAX_MCP_APPS_BRIDGE_JSON_ARRAY_ITEMS
                    && values.iter().all(|value| visit(value, depth + 1, nodes))
            }
            Value::Object(values) => {
                values.len() <= fastmcp_protocol::MAX_MCP_APPS_BRIDGE_JSON_OBJECT_MEMBERS
                    && values.iter().all(|(key, value)| {
                        key.len() <= fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES
                            && visit(value, depth + 1, nodes)
                    })
            }
            Value::String(value) => value.len() <= fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES,
            _ => true,
        }
    }
    visit(value, 0, &mut 0)
        .then_some(())
        .ok_or_else(invalid_view_result)
}

fn is_server_catalog(method: McpAppsRoutedMethod) -> bool {
    matches!(
        method,
        McpAppsRoutedMethod::ResourcesList
            | McpAppsRoutedMethod::ResourceTemplatesList
            | McpAppsRoutedMethod::PromptsList
    )
}

impl WireServerCatalogs {
    fn retained_bytes(&self) -> usize {
        self.cursors
            .iter()
            .map(|(token, cursor)| token.len() + cursor.upstream.len())
            .sum::<usize>()
            + self.binding.as_ref().map_or(0, |binding| {
                binding.view_id.len()
                    + binding.resource_uri.len()
                    + binding.origin.len()
                    + binding.principal_id.len()
                    + binding.server_id.len()
                    + binding.revision.len()
            })
    }

    fn prepare_request(
        &mut self,
        cx: &Cx,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
    ) -> Result<WireCatalogRequest, McpAppsHostError> {
        self.cursors.retain(|_, cursor| !cursor.deadline.expired());
        if self.binding.is_none()
            || (method == McpAppsRoutedMethod::PromptsList && !self.allow_prompts)
        {
            return Err(wire_policy_denied());
        }
        let previous = params
            .and_then(|params| params.get("cursor"))
            .map(|cursor| cursor.as_str().ok_or_else(invalid_view_result))
            .transpose()?;
        match previous {
            Some(token) => {
                let cursor = self
                    .cursors
                    .get(token)
                    .filter(|cursor| {
                        cursor.method == method && cursor.pages < MAX_APPS_CATALOG_PAGES
                    })
                    .ok_or_else(wire_policy_denied)?;
                if cursor.deadline.owner.checkpoint().is_err() {
                    return Err(McpAppsHostError::Core(McpError::request_cancelled()));
                }
                Ok(WireCatalogRequest {
                    params: json!({"cursor": cursor.upstream}),
                    previous: Some(token.to_owned()),
                    deadline: cursor.deadline.clone(),
                    pages: cursor.pages,
                })
            }
            None => Ok(WireCatalogRequest {
                params: json!({}),
                previous: None,
                deadline: WireHostDeadline::new(cx),
                pages: 0,
            }),
        }
    }

    fn prepare_page(
        &self,
        cx: &Cx,
        method: McpAppsRoutedMethod,
        request: &WireCatalogRequest,
        mut result: Value,
        retained_bytes: usize,
    ) -> Result<WirePreparedCatalogPage, McpAppsHostError> {
        // Admission precedes substitution; a malformed final page cannot
        // manufacture a continuation even when its cursor happens to parse.
        validate_final_catalog_payload(method, &result)?;
        let upstream = result
            .get("nextCursor")
            .map(|value| {
                value
                    .as_str()
                    .filter(|cursor| cursor.len() <= MAX_APPS_CATALOG_CURSOR_BYTES)
                    .map(ToOwned::to_owned)
                    .ok_or_else(invalid_view_result)
            })
            .transpose()?;
        let cursor = if let Some(upstream) = upstream {
            let entropy_allowed = with_caller_context(cx, || {
                wire_caller_snapshot(&request.deadline.owner)
                    .capabilities()
                    .entropy
            });
            if request.pages + 1 >= MAX_APPS_CATALOG_PAGES
                || self.cursors.len() - usize::from(request.previous.is_some())
                    >= MAX_APPS_CATALOG_CURSORS
                || !entropy_allowed
            {
                return Err(wire_policy_denied());
            }
            let identifier = fastmcp_core::crypto::draw_security_identifier()
                .map_err(|_| wire_policy_denied())?;
            let token = identifier
                .as_bytes()
                .iter()
                .fold(String::new(), |mut out, byte| {
                    let _ = write!(out, "{byte:02x}");
                    out
                });
            if self.cursors.contains_key(&token)
                || retained_bytes
                    .saturating_add(token.len())
                    .saturating_add(upstream.len())
                    > MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES
            {
                return Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::TooManyInFlight,
                ));
            }
            result["nextCursor"] = Value::String(token.clone());
            Some((
                token,
                WireCatalogCursor {
                    method,
                    upstream,
                    deadline: request.deadline.clone(),
                    pages: request.pages + 1,
                },
            ))
        } else {
            None
        };
        // This is the only outward projection, after HostCursorSubstitution.
        // Keep the exact internal page and upstream cursor out of View state.
        let omitted_sizes = project_apps_catalog(method, &mut result)?;
        Ok(WirePreparedCatalogPage {
            result,
            cursor,
            omitted_sizes,
        })
    }
}

fn validate_final_catalog_payload(
    method: McpAppsRoutedMethod,
    value: &Value,
) -> Result<(), McpAppsHostError> {
    fn exact<T: serde::de::DeserializeOwned + Serialize>(
        value: &Value,
    ) -> Result<(), McpAppsHostError> {
        let typed: T = serde_json::from_value(value.clone()).map_err(|_| invalid_view_result())?;
        let encoded = serde_json::to_value(typed).map_err(|_| invalid_view_result())?;
        (encoded == *value)
            .then_some(())
            .ok_or_else(invalid_view_result)
    }
    match method {
        McpAppsRoutedMethod::ResourcesList => {
            exact::<fastmcp_protocol::FinalListResourcesResult>(value)
        }
        McpAppsRoutedMethod::ResourceTemplatesList => {
            exact::<fastmcp_protocol::FinalListResourceTemplatesResult>(value)
        }
        McpAppsRoutedMethod::PromptsList => {
            exact::<fastmcp_protocol::FinalListPromptsResult>(value)
        }
        _ => Err(invalid_view_result()),
    }
}

/// SDK 1.29's three list roots retain result members, but nested descriptor
/// objects strip unknown members. Reject any such loss rather than returning
/// a page that the View interprets differently. The sole omission here is the
/// plan's optional advisory Resource.size outside JavaScript's safe range.
fn project_apps_catalog(
    method: McpAppsRoutedMethod,
    page: &mut Value,
) -> Result<u64, McpAppsHostError> {
    fn closed(value: &Value, fields: &[&str]) -> Result<(), McpAppsHostError> {
        value
            .as_object()
            .filter(|object| object.keys().all(|key| fields.contains(&key.as_str())))
            .map(|_| ())
            .ok_or_else(invalid_view_result)
    }
    let key = match method {
        McpAppsRoutedMethod::ResourcesList => "resources",
        McpAppsRoutedMethod::ResourceTemplatesList => "resourceTemplates",
        McpAppsRoutedMethod::PromptsList => "prompts",
        _ => return Err(invalid_view_result()),
    };
    let items = page
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .ok_or_else(invalid_view_result)?;
    let mut omitted = 0;
    for item in items {
        closed(
            item,
            match method {
                McpAppsRoutedMethod::ResourcesList => &[
                    "uri",
                    "name",
                    "title",
                    "description",
                    "icons",
                    "mimeType",
                    "size",
                    "annotations",
                    "_meta",
                ],
                McpAppsRoutedMethod::ResourceTemplatesList => &[
                    "uriTemplate",
                    "name",
                    "title",
                    "description",
                    "icons",
                    "mimeType",
                    "annotations",
                    "_meta",
                ],
                McpAppsRoutedMethod::PromptsList => &[
                    "name",
                    "title",
                    "description",
                    "icons",
                    "arguments",
                    "_meta",
                ],
                _ => return Err(invalid_view_result()),
            },
        )?;
        if method == McpAppsRoutedMethod::ResourcesList
            && item
                .get("size")
                .is_some_and(|size| admit_view_numbers(size).is_err())
        {
            item.as_object_mut()
                .ok_or_else(invalid_view_result)?
                .remove("size");
            omitted += 1;
        }
        if let Some(icons) = item.get("icons").and_then(Value::as_array) {
            for icon in icons {
                closed(icon, &["src", "mimeType", "sizes", "theme"])?;
            }
        }
        if let Some(annotations) = item.get("annotations") {
            closed(annotations, &["audience", "priority", "lastModified"])?;
            if let Some(stamp) = annotations.get("lastModified") {
                if !stamp.as_str().is_some_and(apps_sdk29_datetime) {
                    return Err(invalid_view_result());
                }
            }
        }
        if let Some(arguments) = item.get("arguments").and_then(Value::as_array) {
            for argument in arguments {
                closed(argument, &["name", "description", "required"])?;
            }
        }
    }
    admit_view_numbers(page)?;
    Ok(omitted)
}

fn apps_sdk29_datetime(value: &str) -> bool {
    fn number(value: &str) -> Option<u32> {
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| value.parse().ok())
            .flatten()
    }
    if !value.is_ascii() || value.len() < 17 {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        number(&value[..4]),
        number(&value[5..7]),
        number(&value[8..10]),
    ) else {
        return false;
    };
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if !(1..=days).contains(&day) {
        return false;
    }
    let clock = &value[11..];
    let clock = if let Some(clock) = clock.strip_suffix('Z') {
        clock
    } else {
        if clock.len() < 11 {
            return false;
        }
        let offset = &clock[clock.len() - 6..];
        if !matches!(offset.as_bytes()[0], b'+' | b'-')
            || offset.as_bytes()[3] != b':'
            || number(&offset[1..3]).is_none_or(|hour| hour > 23)
            || number(&offset[4..]).is_none_or(|minute| minute > 59)
        {
            return false;
        }
        &clock[..clock.len() - 6]
    };
    if clock.len() < 5
        || clock.as_bytes()[2] != b':'
        || number(&clock[..2]).is_none_or(|hour| hour > 23)
        || number(&clock[3..5]).is_none_or(|minute| minute > 59)
    {
        return false;
    }
    if clock.len() == 5 {
        return true;
    }
    if clock.len() < 8
        || clock.as_bytes()[5] != b':'
        || number(&clock[6..8]).is_none_or(|second| second > 59)
    {
        return false;
    }
    clock.len() == 8
        || (clock.as_bytes()[8] == b'.'
            && clock.len() > 9
            && clock[9..].bytes().all(|byte| byte.is_ascii_digit()))
}

fn expire_wire_host_requests(
    admission: &mut McpAppsBridgeAdmission,
    requests: &mut BTreeMap<McpAppsJsonRpcRequestId, WireHostRequest>,
    staged: &mut Option<StagedViewTools>,
    teardown: &mut Option<(McpAppsJsonRpcRequestId, WireHostDeadline)>,
) -> Result<bool, McpAppsHostError> {
    let mut expired = false;
    if teardown
        .as_ref()
        .is_some_and(|(_, deadline)| deadline.expired())
    {
        for entry in requests.values_mut() {
            if !matches!(entry.state, WireHostRequestState::Complete(_)) {
                entry.state = WireHostRequestState::Complete(McpAppsHostRequestOutcome::ViewClosed);
                entry.retained_bytes = 0;
            }
        }
        admission
            .commit_teardown()
            .map_err(McpAppsHostError::Bridge)?;
        *teardown = None;
        *staged = None;
        return Ok(true);
    }
    let stage_expired = staged
        .as_ref()
        .is_some_and(|stage| stage.deadline.expired());
    for (id, entry) in requests {
        if !matches!(entry.state, WireHostRequestState::Complete(_))
            && (entry.deadline.expired()
                || (stage_expired && matches!(entry.state, WireHostRequestState::List)))
        {
            admission
                .complete_error(McpAppsBridgeDirection::HostToView, id)
                .map_err(McpAppsHostError::Bridge)?;
            if matches!(entry.state, WireHostRequestState::List) {
                *staged = None;
            }
            entry.state =
                WireHostRequestState::Complete(McpAppsHostRequestOutcome::DeadlineExceeded);
            entry.retained_bytes = 0;
            expired = true;
        }
    }
    if stage_expired {
        *staged = None;
        expired = true;
    }
    Ok(expired)
}

/// Await the carrier and all outstanding request clocks together. The clocks
/// retain their original caller context; replacing a wait context cannot
/// extend an already-issued request. No thread or private runtime is created.
async fn receive_wire_host_frame<T: McpAppsWireBridgeTransport>(
    cx: &Cx,
    wait_deadline: Option<Time>,
    transport: &mut T,
    requests: &BTreeMap<McpAppsJsonRpcRequestId, WireHostRequest>,
    staged: &Option<StagedViewTools>,
    teardown: &Option<(McpAppsJsonRpcRequestId, WireHostDeadline)>,
) -> Result<Option<String>, McpAppsHostError> {
    let mut owner = wire_caller_snapshot(cx);
    let mut timers: Vec<_> = requests
        .values()
        .filter(|entry| !matches!(entry.state, WireHostRequestState::Complete(_)))
        .map(|entry| {
            (
                entry.deadline.owner.clone(),
                Box::pin(Sleep::new(entry.deadline.next())),
            )
        })
        .collect();
    if let Some(stage) = staged {
        timers.push((
            stage.deadline.owner.clone(),
            Box::pin(Sleep::new(stage.deadline.next())),
        ));
    }
    if let Some((_, deadline)) = teardown {
        timers.push((
            deadline.owner.clone(),
            Box::pin(Sleep::new(deadline.next())),
        ));
    }
    let (_sender, mut receiver) = asupersync::channel::oneshot::channel::<()>();
    let mut cancelled = pin!(receiver.recv(cx));
    let mut caller_timer = wait_deadline.map(|deadline| Box::pin(Sleep::new(deadline)));
    // An async trait may use a synchronous future factory. Defer that factory
    // too, so construction cannot precede the caller's authority boundary.
    let mut incoming = pin!(CallerContextFuture::new(&owner, async {
        transport.receive_from_view(cx).await
    }));
    poll_fn(|task| {
        owner = wire_caller_snapshot(&owner);
        with_caller_context(&owner, || {
            let mut request_timers_available = true;
            for (clock_owner, timer) in &mut timers {
                if clock_owner.now() >= timer.deadline() {
                    return Poll::Ready(Ok(None));
                }
                if with_caller_context(clock_owner, || {
                    let available = Cx::current().is_some_and(|cx| cx.timer_driver().is_some());
                    request_timers_available &= available;
                    available && timer.as_mut().poll(task).is_ready()
                }) {
                    return Poll::Ready(Ok(None));
                }
            }
            let caller_timer_available =
                Cx::current().is_some_and(|cx| cx.timer_driver().is_some());
            if cx.checkpoint().is_err()
                || cancelled.as_mut().poll(task).is_ready()
                || caller_timer.as_mut().is_some_and(|timer| {
                    caller_timer_available && timer.as_mut().poll(task).is_ready()
                })
            {
                return Poll::Ready(Err(McpAppsHostError::Core(McpError::request_cancelled())));
            }
            match incoming.as_mut().poll(task) {
                Poll::Ready(result) => Poll::Ready(result.map(Some)),
                Poll::Pending
                    if !request_timers_available
                        || (caller_timer.is_some() && !caller_timer_available) =>
                {
                    Poll::Ready(Err(McpAppsHostError::TimerUnavailable))
                }
                Poll::Pending => Poll::Pending,
            }
        })
    })
    .await
}

fn await_wire_operation<T>(
    caller: &Cx,
    deadline: &WireHostDeadline,
    operation: impl Future<Output = Result<T, McpAppsHostError>>,
) -> impl Future<Output = Result<T, McpAppsHostError>> {
    guard_wire_operation(caller, deadline, &crate::OperationWait::External, operation)
}

async fn guard_wire_operation<T>(
    caller: &Cx,
    deadline: &WireHostDeadline,
    wait: &crate::OperationWait,
    operation: impl Future<Output = Result<T, McpAppsHostError>>,
) -> Result<T, McpAppsHostError> {
    // Call sites defer external callback factories in async blocks so their
    // synchronous construction also runs inside the retained caller context.
    // A catalog continuation can retain an older, broader deadline owner.
    // The current waiter and live ambient frame can only narrow its effects.
    let owner = with_caller_context(caller, || wire_caller_snapshot(&deadline.owner));
    // Own the complete wait, including timers and their retained wakers, so
    // abandoning an outbound send cannot widen any destructor's authority.
    CallerContextFuture::new(&owner, async {
        let mut owner = wire_caller_snapshot(&owner);
        let mut operation = pin!(operation);
        let mut timer = pin!(Sleep::new(deadline.next()));
        let (_sender, mut receiver) = asupersync::channel::oneshot::channel::<()>();
        let mut cancelled = pin!(receiver.recv(&deadline.owner));
        let (_caller_sender, mut caller_receiver) = asupersync::channel::oneshot::channel::<()>();
        let mut caller_cancelled = pin!(caller_receiver.recv(caller));
        let mut caller_timer = caller
            .budget()
            .deadline
            .map(|deadline| Box::pin(Sleep::new(deadline)));
        poll_fn(|task| {
            owner = wire_caller_snapshot(&owner);
            with_caller_context(&owner, || {
                let mut caller_timer_available = false;
                if with_caller_context(caller, || {
                    caller_timer_available =
                        Cx::current().is_some_and(|cx| cx.timer_driver().is_some());
                    caller.checkpoint().is_err()
                        || caller_cancelled.as_mut().poll(task).is_ready()
                        || caller_timer.as_mut().is_some_and(|timer| {
                            caller_timer_available && timer.as_mut().poll(task).is_ready()
                        })
                }) {
                    return Poll::Ready(Err(McpAppsHostError::Core(McpError::request_cancelled())));
                }
                if deadline.expired() {
                    return Poll::Ready(Err(McpAppsHostError::DeadlineExceeded));
                }
                if deadline.owner.checkpoint().is_err() || cancelled.as_mut().poll(task).is_ready()
                {
                    return Poll::Ready(Err(McpAppsHostError::Core(McpError::request_cancelled())));
                }
                let owner_timer_available =
                    Cx::current().is_some_and(|cx| cx.timer_driver().is_some());
                if owner_timer_available && timer.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Err(McpAppsHostError::DeadlineExceeded));
                }
                match wait.poll(operation.as_mut(), task) {
                    (Poll::Pending, false)
                        if !owner_timer_available
                            || (caller_timer.is_some() && !caller_timer_available) =>
                    {
                        Poll::Ready(Err(McpAppsHostError::TimerUnavailable))
                    }
                    (other, _) => other,
                }
            })
        })
        .await
    })
    .await
}

fn cancel_deferred_view_request(
    admission: &mut McpAppsBridgeAdmission,
    frames: &mut VecDeque<String>,
    requests: &mut BTreeSet<McpAppsJsonRpcRequestId>,
    cancelled: &McpAppsCancelledControlParams,
) -> Result<bool, McpAppsHostError> {
    let Some(id) = cancelled
        .request_id
        .as_ref()
        .filter(|id| requests.contains(*id))
    else {
        return Ok(false);
    };
    admission
        .complete_error(McpAppsBridgeDirection::ViewToHost, id)
        .map_err(McpAppsHostError::Bridge)?;
    requests.remove(id);
    frames.retain(|frame| {
        !matches!(
            McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::ViewToHost, frame),
            Ok(McpAppsJsonRpcEnvelope::Request { id: queued, .. }) if &queued == id
        )
    });
    Ok(true)
}

fn wire_policy_denied() -> McpAppsHostError {
    McpAppsHostError::Core(McpError::invalid_request(
        "MCP Apps host policy refused the operation",
    ))
}

fn wire_policy_checkpoint(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
) -> Result<(), McpAppsHostError> {
    if cancellation.is_cancel_requested() || cx.checkpoint().is_err() {
        return Err(McpAppsHostError::Core(McpError::request_cancelled()));
    }
    Ok(())
}

fn permits_content(
    modalities: &McpAppsContentBlockModalities,
    content: &[fastmcp_protocol::common_types::ContentBlock],
) -> bool {
    use fastmcp_protocol::common_types::ContentBlock;
    content.iter().all(|block| match block {
        ContentBlock::Text { .. } => modalities.text.is_some(),
        ContentBlock::Image { .. } => modalities.image.is_some(),
        ContentBlock::Audio { .. } => modalities.audio.is_some(),
        ContentBlock::ResourceLink { .. } => modalities.resource_link.is_some(),
        ContentBlock::Resource { .. } => modalities.resource.is_some(),
    })
}

impl<T: McpAppsWireBridgeTransport, P: McpAppsWireHostPolicy> McpAppsWireHost<T, P> {
    pub(crate) fn new_negotiated(
        transport: T,
        configuration: McpAppsWireHostConfiguration,
        policy: P,
        activation_proof: McpAppsActivationProof,
    ) -> Self {
        let admission = activation_proof.admission();
        Self {
            transport,
            activation_proof,
            admission,
            next_host_id: McpAppsHostIdAllocator::default(),
            configuration,
            sandbox_policy: None,
            policy,
            forwarding_wait: crate::OperationWait::External,
            state: McpAppsWireHostState::default(),
            deferred_view_frames: VecDeque::new(),
            deferred_view_requests: BTreeSet::new(),
            host_requests: BTreeMap::new(),
            view_tools: BTreeMap::new(),
            staged_view_tools: None,
            teardown_request: None,
            server_catalogs: WireServerCatalogs::default(),
            disconnected: false,
        }
    }

    /// Attaches embedder effects while retaining this Host's MCP forwarding.
    ///
    /// Use after [`crate::Client::mcp_apps_wire_host`] or
    /// [`crate::HttpClient::mcp_apps_wire_host`] to supply consent, sampling,
    /// model context and renderer hooks without reimplementing core requests. The
    /// original initialization policy, fresh core IDs, cancellation cleanup
    /// and selected-era result validation remain in force.
    ///
    /// This consumes and preserves the same Host, including its activation,
    /// lifecycle, capabilities, pending requests and catalog. It never
    /// reinitializes a View or revives a disconnected one. New callbacks apply
    /// to future effects; already accepted host state remains unchanged.
    /// When composed repeatedly, ordinary effects use the latest callbacks,
    /// while cancellation retains every prior cleanup and observer in order
    /// before invoking the new observer. Only the latest effects can grant a
    /// new remote Task cancellation; a previously committed grant retains its
    /// original caller and bounded cleanup until settlement.
    #[must_use]
    pub fn with_effects<E: McpAppsWireHostEffects>(
        self,
        effects: E,
    ) -> McpAppsWireHost<T, McpAppsWireHostWithEffects<P, E>> {
        McpAppsWireHost {
            transport: self.transport,
            activation_proof: self.activation_proof,
            admission: self.admission,
            next_host_id: self.next_host_id,
            configuration: self.configuration,
            sandbox_policy: self.sandbox_policy,
            policy: McpAppsWireHostWithEffects {
                forwarding: self.policy,
                effects,
            },
            forwarding_wait: self.forwarding_wait,
            state: self.state,
            deferred_view_frames: self.deferred_view_frames,
            deferred_view_requests: self.deferred_view_requests,
            host_requests: self.host_requests,
            view_tools: self.view_tools,
            staged_view_tools: self.staged_view_tools,
            teardown_request: self.teardown_request,
            server_catalogs: self.server_catalogs,
            disconnected: self.disconnected,
        }
    }

    /// Installs the exact compiled sandbox before View initialization. Its
    /// grant set must match the initialization callback's sandbox response;
    /// inconsistent callbacks fail before any initialization result is sent.
    /// Resource declarations cannot grant permissions outside the policy
    /// supplied to the external renderer. Once initialization begins, policy
    /// changes require a fresh View.
    ///
    /// This does not render HTML, install browser CSP, validate document
    /// conformance, or replace the Host's external-domain warning requirement.
    pub fn with_sandbox_policy(
        mut self,
        policy: fastmcp_protocol::McpAppsSandboxPolicy,
    ) -> Result<Self, McpAppsHostError> {
        if self.disconnected || self.lifecycle() != McpAppsBridgeLifecycle::New {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidLifecycle,
            ));
        }
        self.configuration.host_capabilities.sandbox = Some(
            fastmcp_protocol::McpAppsSandboxCapabilities::from_policy(&policy),
        );
        self.sandbox_policy = Some(policy);
        Ok(self)
    }

    /// Returns the immutable renderer-facing policy retained for this View.
    #[must_use]
    pub fn sandbox_policy(&self) -> Option<&fastmcp_protocol::McpAppsSandboxPolicy> {
        self.sandbox_policy.as_ref()
    }

    /// Authorizes catalog forwarding for this exact admitted View and MCP
    /// security partition. List bridges are disabled until this is installed.
    /// The carrier must already enforce the bound resource/origin; these Host
    /// values describe that decision and do not authenticate browser messages.
    ///
    /// `allow_prompts` additionally asserts that the installed forwarding
    /// policy discovered and authorized this same server's prompts capability.
    /// Apps defines no `serverPrompts` capability, so none is advertised.
    ///
    /// Rebinding, even to identical strings, invalidates every old continuation.
    /// The embedder must rebind or revoke before changing origin, principal,
    /// server, authorization, connection generation, or catalog revision. The
    /// built-in forwarding policies hold an exclusive borrow of their client.
    /// This method does not discover identity or detect external policy changes.
    pub fn bind_server_catalogs(
        &mut self,
        binding: McpAppsCatalogBinding,
        allow_prompts: bool,
    ) -> Result<(), McpAppsHostError> {
        if self.disconnected
            || matches!(
                self.lifecycle(),
                McpAppsBridgeLifecycle::Closing | McpAppsBridgeLifecycle::Closed
            )
        {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidLifecycle,
            ));
        }
        binding.validate()?;
        let replacement = WireServerCatalogs {
            binding: Some(binding),
            allow_prompts,
            ..WireServerCatalogs::default()
        };
        if self
            .retained_tool_bytes()
            .saturating_sub(self.server_catalogs.retained_bytes())
            .saturating_add(replacement.retained_bytes())
            > MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES
        {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::TooManyInFlight,
            ));
        }
        self.server_catalogs = replacement;
        self.invalidate_deferred_catalog_requests();
        Ok(())
    }

    /// Withdraws same-server catalog authorization and invalidates all its
    /// outstanding continuation handles. It does not change View-owned tools.
    pub fn revoke_server_catalogs(&mut self) {
        self.server_catalogs = WireServerCatalogs::default();
        self.invalidate_deferred_catalog_requests();
    }

    fn invalidate_deferred_catalog_requests(&mut self) {
        self.server_catalogs
            .invalidated_requests
            .retain(|id| self.deferred_view_requests.contains(id));
        for frame in &self.deferred_view_frames {
            if let Ok(McpAppsJsonRpcEnvelope::Request { id, method, .. }) =
                McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::ViewToHost, frame)
            {
                if is_server_catalog(method) {
                    self.server_catalogs.invalidated_requests.insert(id);
                }
            }
        }
    }

    /// Bounded diagnostic count of optional unsafe resource-size hints omitted
    /// from successfully delivered catalog pages in the current binding.
    #[must_use]
    pub fn omitted_catalog_size_hints(&self) -> u64 {
        if self.disconnected {
            0
        } else {
            self.server_catalogs.omitted_sizes
        }
    }

    #[must_use]
    pub const fn lifecycle(&self) -> McpAppsBridgeLifecycle {
        if self.disconnected {
            McpAppsBridgeLifecycle::Closed
        } else {
            self.admission.lifecycle()
        }
    }

    /// The last context replacement accepted by this View's host policy.
    /// An accepted empty update is retained as an empty value, not a missing
    /// update. The slot is cleared when teardown begins and grants no authority.
    #[must_use]
    pub fn model_context(&self) -> Option<&McpAppsUpdateModelContextParams> {
        if self.disconnected {
            None
        } else {
            self.state.model_context.as_ref()
        }
    }

    /// The actual mode from initialization or the last accepted mode operation.
    #[must_use]
    pub const fn display_mode(&self) -> Option<McpAppsDisplayMode> {
        if self.disconnected {
            None
        } else {
            self.state.host_context.display_mode
        }
    }

    /// Reads the last complete catalog for this View only. A partial or
    /// rejected refresh never replaces the prior catalog.
    pub fn view_tools(&self) -> impl Iterator<Item = &McpAppsViewTool> {
        self.view_tools
            .values()
            .filter(|_| !self.disconnected && self.lifecycle() == McpAppsBridgeLifecycle::Active)
            .map(AsRef::as_ref)
    }

    /// Takes exactly one correlated Host request outcome, releasing its
    /// retained byte and count budget. Pending and unknown IDs return `None`.
    pub fn take_host_response(
        &mut self,
        request_id: &McpAppsJsonRpcRequestId,
    ) -> Option<McpAppsWireHostResponse> {
        if self.disconnected {
            self.disconnect_view();
        }
        if !matches!(
            self.host_requests.get(request_id)?.state,
            WireHostRequestState::Complete(_)
        ) {
            return None;
        }
        let entry = self.host_requests.remove(request_id)?;
        let WireHostRequestState::Complete(outcome) = entry.state else {
            return None;
        };
        Some(McpAppsWireHostResponse {
            request_id: request_id.clone(),
            method: entry.method,
            outcome,
        })
    }

    /// Drives this same View until one previously issued Host request has a
    /// terminal outcome. Other request outcomes remain independently retained.
    /// Cancelling this future leaves the request owned by the Host; callers
    /// may resume waiting or explicitly send its cancellation control.
    pub async fn wait_for_host_response(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
    ) -> Result<McpAppsWireHostResponse, McpAppsHostError> {
        loop {
            if let Some(response) = self.take_host_response(request_id) {
                return Ok(response);
            }
            if !self.host_requests.contains_key(request_id) {
                return Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::UnknownCorrelation,
                ));
            }
            self.process_next(cx).await?;
        }
    }

    /// Receives, decodes, and atomically admits exactly one View frame.
    ///
    /// A View request remains request-owned while its policy work is pending:
    /// this method concurrently receives one matching cancellation and drops
    /// that work before committing the cancellation disposition. Other frames
    /// are deferred and replayed after the request reaches a terminal result.
    /// Retained native transport cleanup runs after that synchronous commit
    /// and before another frame is admitted. Dropping this drive preserves
    /// native cleanup for the next drive; it does not itself commit a View
    /// cancellation or release an outstanding View correlation.
    /// A receive failure that abandons an already admitted request closes
    /// the View because its terminal response can no longer be delivered.
    pub async fn process_next(&mut self, cx: &Cx) -> Result<(), McpAppsHostError> {
        CallerContextFuture::new(cx, async {
            let cleanup = self.policy.transport_cleanup().settle().await;
            if let Err(error) = cleanup {
                self.disconnect_view();
                return Err(error);
            }
            let result = self.process_next_frame(cx).await;
            let cleanup = self.policy.transport_cleanup().settle().await;
            if cleanup.is_err() {
                self.disconnect_view();
            }
            // Preserve the original operation error if its cleanup also failed.
            result.and(cleanup)
        })
        .await
    }

    async fn process_next_frame(&mut self, cx: &Cx) -> Result<(), McpAppsHostError> {
        if self.disconnected {
            self.disconnect_view();
            return Err(McpAppsHostError::Transport(
                "MCP Apps View is disconnected".to_owned(),
            ));
        }
        self.server_catalogs
            .invalidated_requests
            .retain(|id| self.deferred_view_requests.contains(id));
        if self.lifecycle() != McpAppsBridgeLifecycle::Active {
            self.deferred_view_frames.clear();
            for id in std::mem::take(&mut self.deferred_view_requests) {
                let _ = self
                    .admission
                    .complete_error(McpAppsBridgeDirection::ViewToHost, &id);
            }
        }
        if expire_wire_host_requests(
            &mut self.admission,
            &mut self.host_requests,
            &mut self.staged_view_tools,
            &mut self.teardown_request,
        )? {
            if self.lifecycle() == McpAppsBridgeLifecycle::Closed {
                self.view_tools.clear();
                self.state = McpAppsWireHostState::default();
            }
            return Ok(());
        }
        // Policy callbacks execute serially. Preserve new View application
        // requests until outstanding Host requests settle, while continuing
        // to receive their correlated terminal/control frames immediately.
        let host_pending = self
            .host_requests
            .values()
            .any(|entry| !matches!(entry.state, WireHostRequestState::Complete(_)));
        let frame = match if host_pending {
            None
        } else {
            self.deferred_view_frames.pop_front()
        } {
            Some(frame) => frame,
            None => match receive_wire_host_frame(
                cx,
                cx.budget().deadline,
                &mut self.transport,
                &self.host_requests,
                &self.staged_view_tools,
                &self.teardown_request,
            )
            .await
            {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    expire_wire_host_requests(
                        &mut self.admission,
                        &mut self.host_requests,
                        &mut self.staged_view_tools,
                        &mut self.teardown_request,
                    )?;
                    if self.lifecycle() == McpAppsBridgeLifecycle::Closed {
                        self.view_tools.clear();
                        self.state = McpAppsWireHostState::default();
                    }
                    return Ok(());
                }
                Err(error) => {
                    if matches!(error, McpAppsHostError::Transport(_)) {
                        self.disconnect_view();
                    }
                    return Err(error);
                }
            },
        };
        let envelope = McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::ViewToHost, &frame)
            .map_err(McpAppsHostError::Bridge)?;
        if host_pending && matches!(envelope, McpAppsJsonRpcEnvelope::Request { .. }) {
            if self.deferred_view_frames.len() >= MAX_MCP_APPS_BRIDGE_IN_FLIGHT
                || self.retained_tool_bytes() + frame.len() > MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES
            {
                return Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::TooManyInFlight,
                ));
            }
            if let McpAppsJsonRpcEnvelope::Request {
                id,
                method,
                progress_token,
                ..
            } = &envelope
            {
                self.admission
                    .admit_request(
                        McpAppsBridgeDirection::ViewToHost,
                        id.clone(),
                        *method,
                        progress_token.clone(),
                    )
                    .map_err(McpAppsHostError::Bridge)?;
                self.deferred_view_requests.insert(id.clone());
            }
            self.deferred_view_frames.push_back(frame);
            return Ok(());
        }
        match envelope {
            McpAppsJsonRpcEnvelope::Request {
                id,
                method,
                params,
                progress_token,
            } => {
                if !self.deferred_view_requests.remove(&id) {
                    self.admission
                        .admit_request(
                            McpAppsBridgeDirection::ViewToHost,
                            id.clone(),
                            method,
                            progress_token,
                        )
                        .map_err(McpAppsHostError::Bridge)?;
                }
                self.handle_view_request(cx, id, method, params).await
            }
            McpAppsJsonRpcEnvelope::Notification { method, params } => {
                self.admission
                    .admit_notification(McpAppsBridgeDirection::ViewToHost, method, params.as_ref())
                    .map_err(McpAppsHostError::Bridge)?;
                self.handle_view_notification(cx, method, params).await
            }
            McpAppsJsonRpcEnvelope::Response { id, result } => {
                self.complete_host_request(cx, id, Ok(result)).await
            }
            McpAppsJsonRpcEnvelope::Error { id, error } => {
                self.complete_host_request(cx, id, Err(error)).await
            }
        }
    }

    fn retained_tool_bytes(&self) -> usize {
        view_catalog_bytes(&self.view_tools)
            + self
                .staged_view_tools
                .as_ref()
                .map_or(0, staged_view_tool_bytes)
            + self
                .host_requests
                .values()
                .map(|entry| entry.retained_bytes)
                .sum::<usize>()
            + self
                .deferred_view_frames
                .iter()
                .map(String::len)
                .sum::<usize>()
            + self.server_catalogs.retained_bytes()
    }

    fn disconnect_view(&mut self) {
        self.disconnected = true;
        self.view_tools.clear();
        self.staged_view_tools = None;
        self.deferred_view_frames.clear();
        self.deferred_view_requests.clear();
        self.state = McpAppsWireHostState::default();
        self.revoke_server_catalogs();
        for (id, entry) in &mut self.host_requests {
            if !matches!(entry.state, WireHostRequestState::Complete(_)) {
                let _ = self
                    .admission
                    .complete_error(McpAppsBridgeDirection::HostToView, id);
                entry.state = WireHostRequestState::Complete(McpAppsHostRequestOutcome::ViewClosed);
                entry.retained_bytes = 0;
            }
        }
        if self.admission.lifecycle() == McpAppsBridgeLifecycle::Active {
            let _ = self.admission.begin_teardown();
        }
        if self.admission.lifecycle() == McpAppsBridgeLifecycle::Closing {
            let _ = self.admission.commit_teardown();
        }
        self.teardown_request = None;
    }

    async fn complete_host_request(
        &mut self,
        cx: &Cx,
        id: McpAppsJsonRpcRequestId,
        result: Result<Value, McpAppsJsonRpcError>,
    ) -> Result<(), McpAppsHostError> {
        if self
            .teardown_request
            .as_ref()
            .is_some_and(|(request_id, _)| request_id == &id)
        {
            match &result {
                Ok(value) => {
                    self.admission
                        .complete_response(McpAppsBridgeDirection::HostToView, &id, value)
                }
                Err(_) => self
                    .admission
                    .complete_error(McpAppsBridgeDirection::HostToView, &id),
            }
            .map_err(McpAppsHostError::Bridge)?;
            self.admission
                .commit_teardown()
                .map_err(McpAppsHostError::Bridge)?;
            self.teardown_request = None;
            self.view_tools.clear();
            self.staged_view_tools = None;
            self.state.model_context = None;
            self.revoke_server_catalogs();
            for entry in self.host_requests.values_mut() {
                if !matches!(entry.state, WireHostRequestState::Complete(_)) {
                    entry.state =
                        WireHostRequestState::Complete(McpAppsHostRequestOutcome::ViewClosed);
                    entry.retained_bytes = 0;
                }
            }
            return Ok(());
        }
        let entry = self
            .host_requests
            .get(&id)
            .filter(|entry| !matches!(entry.state, WireHostRequestState::Complete(_)))
            .ok_or(McpAppsHostError::Bridge(
                McpAppsBridgeError::UnknownCorrelation,
            ))?;
        let was_list = matches!(entry.state, WireHostRequestState::List);
        let old_bytes = entry.retained_bytes;
        let deadline = entry.deadline.clone();
        let mut prepared_catalog = None;
        let mut prepared_stage = None;
        let parsed = match &result {
            Err(error) => serde_json::to_vec(error)
                .map(|bytes| {
                    (
                        McpAppsHostRequestOutcome::PeerError(error.clone()),
                        bytes.len(),
                    )
                })
                .map_err(|_| invalid_view_result()),
            Ok(value) => McpAppsJsonRpcEnvelope::validate_response_for(entry.method, value)
                .map_err(McpAppsHostError::Bridge)
                .and_then(|()| match &entry.state {
                    WireHostRequestState::List => {
                        let page = decode_view_tool_page(value)?;
                        let pages = self
                            .staged_view_tools
                            .as_ref()
                            .map_or(Some(1), |stage| stage.pages.checked_add(1))
                            .filter(|pages| *pages <= MAX_APPS_CATALOG_PAGES)
                            .ok_or_else(invalid_view_result)?;
                        // Cursor values are opaque. Count admitted pages rather
                        // than interpreting repeated or empty tokens as cycles.
                        // A final page may use the entire bound, but a continued
                        // page cannot authorize a request beyond that bound.
                        if pages == MAX_APPS_CATALOG_PAGES && page.next_cursor.is_some() {
                            return Err(invalid_view_result());
                        }
                        let mut tools = self
                            .staged_view_tools
                            .as_ref()
                            .map_or_else(BTreeMap::new, |stage| stage.tools.clone());
                        for tool in &page.tools {
                            if tools
                                .insert(tool.descriptor.name.clone(), Arc::clone(tool))
                                .is_some()
                            {
                                return Err(invalid_view_result());
                            }
                        }
                        if tools.len() > MAX_MCP_APPS_VIEW_TOOLS {
                            return Err(invalid_view_result());
                        }
                        if let Some(cursor) = &page.next_cursor {
                            let mut cursor_deadline = self
                                .staged_view_tools
                                .as_ref()
                                .map_or_else(|| deadline.clone(), |stage| stage.deadline.clone());
                            cursor_deadline.progress();
                            prepared_stage = Some(StagedViewTools {
                                tools,
                                next_cursor: cursor.clone(),
                                pages,
                                deadline: cursor_deadline,
                            });
                        } else {
                            prepared_catalog = Some(tools);
                        }
                        let bytes = page
                            .tools
                            .iter()
                            .map(|tool| view_tool_bytes(tool))
                            .sum::<usize>()
                            + page.next_cursor.as_ref().map_or(0, String::len);
                        Ok((McpAppsHostRequestOutcome::ToolsList(page), bytes))
                    }
                    WireHostRequestState::Call(tool) => {
                        let response = decode_view_tool_result(value, tool)?;
                        let bytes = serde_json::to_vec(value)
                            .map_err(|_| invalid_view_result())?
                            .len();
                        Ok((McpAppsHostRequestOutcome::ToolCall(response), bytes))
                    }
                    WireHostRequestState::Ping => Ok((McpAppsHostRequestOutcome::Ping, 0)),
                    WireHostRequestState::Complete(_) => Err(invalid_view_result()),
                }),
        };
        let (mut outcome, mut bytes) =
            parsed.unwrap_or((McpAppsHostRequestOutcome::InvalidResponse, 0));
        let mut retained = self.retained_tool_bytes().saturating_sub(old_bytes) + bytes;
        if was_list {
            retained = retained.saturating_sub(
                self.staged_view_tools
                    .as_ref()
                    .map_or(0, staged_view_tool_bytes),
            );
            if let Some(tools) = &prepared_catalog {
                retained = retained.saturating_sub(view_catalog_bytes(&self.view_tools))
                    + view_catalog_bytes(tools);
            }
            retained += prepared_stage.as_ref().map_or(0, staged_view_tool_bytes);
        }
        if retained > MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES {
            outcome = McpAppsHostRequestOutcome::InvalidResponse;
            bytes = 0;
        }
        // Every correlated terminal frame retires exactly once, including a
        // malformed result. It cannot occupy a live slot forever or acquire
        // authority by sending a later replacement response.
        self.admission
            .complete_error(McpAppsBridgeDirection::HostToView, &id)
            .map_err(McpAppsHostError::Bridge)?;
        let commit_catalog = matches!(outcome, McpAppsHostRequestOutcome::ToolsList(_));
        if was_list {
            self.staged_view_tools = None;
        }
        let entry = self
            .host_requests
            .get_mut(&id)
            .expect("correlation retained during validation");
        entry.state = WireHostRequestState::Complete(outcome);
        entry.retained_bytes = bytes;
        if commit_catalog {
            self.staged_view_tools = prepared_stage;
            if let Some(tools) = prepared_catalog {
                self.view_tools = tools;
                self.retire_view_tool_requests(cx, McpAppsHostRequestOutcome::CatalogChanged)
                    .await?;
            }
        }
        Ok(())
    }

    async fn retire_view_tool_requests(
        &mut self,
        cx: &Cx,
        outcome: McpAppsHostRequestOutcome,
    ) -> Result<(), McpAppsHostError> {
        let mut ids = Vec::new();
        for (id, entry) in &mut self.host_requests {
            if matches!(
                entry.state,
                WireHostRequestState::List | WireHostRequestState::Call(_)
            ) {
                self.admission
                    .complete_error(McpAppsBridgeDirection::HostToView, id)
                    .map_err(McpAppsHostError::Bridge)?;
                entry.state = WireHostRequestState::Complete(outcome.clone());
                entry.retained_bytes = 0;
                ids.push(id.clone());
            }
        }
        for id in ids {
            if self.lifecycle() != McpAppsBridgeLifecycle::Active {
                break;
            }
            self.send_envelope(
                cx,
                McpAppsJsonRpcEnvelope::Notification {
                    method: McpAppsRoutedMethod::Cancelled,
                    params: Some(json!({"requestId": id})),
                },
            )
            .await?;
        }
        Ok(())
    }

    /// Revokes this View's tool authority and retires its exact pending calls
    /// and cursors. Embedders use this when consent, origin, or policy changes.
    pub async fn revoke_view_tools(&mut self, cx: &Cx) -> Result<(), McpAppsHostError> {
        self.state.view_tools_capability = None;
        self.view_tools.clear();
        self.staged_view_tools = None;
        self.retire_view_tool_requests(cx, McpAppsHostRequestOutcome::Cancelled)
            .await
    }

    async fn handle_view_request(
        &mut self,
        cx: &Cx,
        id: McpAppsJsonRpcRequestId,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
    ) -> Result<(), McpAppsHostError> {
        let catalog = if is_server_catalog(method) {
            let prepared = if self.server_catalogs.invalidated_requests.remove(&id) {
                Err(wire_policy_denied())
            } else {
                self.server_catalogs
                    .prepare_request(cx, method, params.as_ref())
            };
            match prepared {
                Ok(prepared) => Some(prepared),
                Err(error) => {
                    return self
                        .finish_view_request(cx, id, method, params.as_ref(), None, Err(error))
                        .await;
                }
            }
        } else {
            None
        };
        // Every admitted View request owns one bounded policy operation.
        // Capture this clock once, before polling the callback: queued frames
        // and repeated wakeups must never restart its budget. Catalog
        // continuations retain the deadline of their original pagination chain.
        let deadline = catalog.as_ref().map_or_else(
            || WireHostDeadline::new(cx),
            |request| request.deadline.clone(),
        );
        let cancellation = McpRequestCancellation::new();
        let mut execution = Box::pin(async {
            let operation = Self::dispatch_view_request(
                &mut self.policy,
                &self.configuration,
                &mut self.state,
                cx,
                &cancellation,
                method,
                catalog
                    .as_ref()
                    .map_or(params.as_ref(), |request| Some(&request.params)),
            );
            guard_wire_operation(cx, &deadline, &self.forwarding_wait, operation).await
        });
        let mut deferred_error = None;
        loop {
            expire_wire_host_requests(
                &mut self.admission,
                &mut self.host_requests,
                &mut self.staged_view_tools,
                &mut self.teardown_request,
            )?;
            // The selected execution already guards the caller deadline. A
            // second timer here would reject its self-waking driver yield
            // whenever the View has no cancellation waiting.
            let mut incoming = Box::pin(receive_wire_host_frame(
                cx,
                None,
                &mut self.transport,
                &self.host_requests,
                &self.staged_view_tools,
                &self.teardown_request,
            ));
            let selected = Select::new(&mut execution, &mut incoming)
                .await
                .map_err(|error| McpAppsHostError::Transport(error.to_string()))?;
            match selected {
                Either::Left(result) => {
                    drop(incoming);
                    drop(execution);
                    let completion = self
                        .finish_view_request(cx, id, method, params.as_ref(), catalog, result)
                        .await;
                    return match (completion, deferred_error) {
                        (Err(error), _) => Err(error),
                        (Ok(()), Some(error)) => Err(error),
                        (Ok(()), None) => Ok(()),
                    };
                }
                Either::Right(frame) => {
                    drop(incoming);
                    let frame = match frame {
                        Ok(Some(frame)) => frame,
                        Ok(None) => continue,
                        Err(error) => {
                            drop(execution);
                            // The request was admitted and has no terminal
                            // response or matching View cancellation. Never
                            // leave its correlation on a reusable bridge.
                            self.disconnect_view();
                            return Err(error);
                        }
                    };
                    if let Ok(McpAppsJsonRpcEnvelope::Notification {
                        method: McpAppsRoutedMethod::Cancelled,
                        params,
                    }) =
                        McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::ViewToHost, &frame)
                    {
                        let cancelled = decode_params(params.as_ref())?;
                        if cancel_deferred_view_request(
                            &mut self.admission,
                            &mut self.deferred_view_frames,
                            &mut self.deferred_view_requests,
                            &cancelled,
                        )? {
                            continue;
                        }
                    }
                    match Self::matching_view_cancellation(&self.admission, &id, &frame) {
                        Ok(Some(params)) => {
                            // Give the request-owned forwarding policy the
                            // cancellation it was explicitly handed before
                            // committing the Apps control.  The real stdio
                            // policy flushes the released multiplexed owner
                            // into its one upstream cancellation frame; the
                            // real HTTP policy abandons its owned response
                            // body.  Neither path may produce a local Apps
                            // response after this matching control wins.
                            cancellation.cancel();
                            // This is the request-owned cancellation boundary:
                            // dropping the in-flight future releases every
                            // resource it owns without detaching work into the
                            // ambient Host context. Do not await a policy here;
                            // a non-cooperative embedder policy must not hold
                            // the View bridge or delay this cancellation commit.
                            drop(execution);
                            self.commit_view_cancellation(cx, &id, &params)?;
                            return Ok(());
                        }
                        Ok(None) => {
                            let retained = self
                                .deferred_view_frames
                                .iter()
                                .map(String::len)
                                .sum::<usize>()
                                + view_catalog_bytes(&self.view_tools)
                                + self
                                    .staged_view_tools
                                    .as_ref()
                                    .map_or(0, staged_view_tool_bytes)
                                + self
                                    .host_requests
                                    .values()
                                    .map(|entry| entry.retained_bytes)
                                    .sum::<usize>()
                                + self.server_catalogs.retained_bytes();
                            if self.deferred_view_frames.len() >= MAX_MCP_APPS_BRIDGE_IN_FLIGHT
                                || retained + frame.len() > MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES
                            {
                                drop(execution);
                                self.admission
                                    .complete_error(McpAppsBridgeDirection::ViewToHost, &id)
                                    .map_err(McpAppsHostError::Bridge)?;
                                return Err(McpAppsHostError::Bridge(
                                    McpAppsBridgeError::TooManyInFlight,
                                ));
                            }
                            if let Ok(McpAppsJsonRpcEnvelope::Request {
                                id,
                                method,
                                progress_token,
                                ..
                            }) = McpAppsJsonRpcEnvelope::decode(
                                McpAppsBridgeDirection::ViewToHost,
                                &frame,
                            ) {
                                if let Err(error) = self.admission.admit_request(
                                    McpAppsBridgeDirection::ViewToHost,
                                    id.clone(),
                                    method,
                                    progress_token,
                                ) {
                                    deferred_error.get_or_insert(McpAppsHostError::Bridge(error));
                                    continue;
                                }
                                self.deferred_view_requests.insert(id);
                            }
                            self.deferred_view_frames.push_back(frame);
                        }
                        Err(error) => {
                            // The malformed or unmatched control cannot affect
                            // the live request. Surface it only after that
                            // request has reached a terminal state.
                            deferred_error.get_or_insert(error);
                        }
                    }
                }
            }
        }
    }

    async fn finish_view_request(
        &mut self,
        cx: &Cx,
        id: McpAppsJsonRpcRequestId,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
        catalog: Option<WireCatalogRequest>,
        result: Result<Value, McpAppsHostError>,
    ) -> Result<(), McpAppsHostError> {
        let mut prepared_catalog = None;
        let result = result.and_then(|result| {
            if method == McpAppsRoutedMethod::Initialize {
                if let Some(policy) = &self.sandbox_policy {
                    McpAppsJsonRpcEnvelope::validate_response_for(method, &result)
                        .map_err(McpAppsHostError::Bridge)?;
                    let initialized: McpAppsPinnedInitializeResult = decode_params(Some(&result))?;
                    let expected = Some(fastmcp_protocol::McpAppsSandboxCapabilities::from_policy(
                        policy,
                    ));
                    if initialized.host_capabilities.sandbox != expected {
                        return Err(wire_policy_denied());
                    }
                }
            }
            let result = if let Some(request) = &catalog {
                let prepared = self.server_catalogs.prepare_page(
                    cx,
                    method,
                    request,
                    result,
                    self.retained_tool_bytes(),
                )?;
                let result = prepared.result.clone();
                prepared_catalog = Some(prepared);
                result
            } else {
                result
            };
            McpAppsJsonRpcEnvelope::validate_response_for(method, &result)
                .map_err(McpAppsHostError::Bridge)?;
            // Individual content fields may all be valid while their complete
            // frame exceeds the carrier bound. This also applies to ordinary
            // tool/resource results and completed Tasks, whose effects have
            // already committed. Preflight once, before choosing the terminal
            // branch, so a refused result still gets one sanitized error and
            // releases its View correlation without replaying the operation.
            let frame = McpAppsJsonRpcEnvelope::Response {
                id: id.clone(),
                result: result.clone(),
            }
            .encode(McpAppsBridgeDirection::HostToView)
            .map_err(McpAppsHostError::Bridge)?;
            Ok((result, frame))
        });
        match result {
            Ok((result, frame)) => {
                let initialization = if method == McpAppsRoutedMethod::Initialize {
                    let response: McpAppsPinnedInitializeResult = decode_params(Some(&result))?;
                    let request: McpAppsPinnedInitializeParams = decode_params(params)?;
                    let declared_modes = params
                        .and_then(|params| params.get("appCapabilities"))
                        .and_then(|capabilities| capabilities.get("availableDisplayModes"))
                        .map(|_| request.app_capabilities.available_display_modes);
                    Some((response, declared_modes, request.app_capabilities.tools))
                } else {
                    None
                };
                if let (Some(request), Some(prepared)) = (catalog, prepared_catalog) {
                    // Preflight every fallible encode, quota and correlation
                    // step before entering the carrier. A dropped/failed send
                    // fences the Host; success has one synchronous commit.
                    let mut admission = self.admission.clone();
                    admission
                        .complete_response(McpAppsBridgeDirection::ViewToHost, &id, &result)
                        .map_err(McpAppsHostError::Bridge)?;
                    let mut guard = WireDeliveryGuard {
                        disconnected: &mut self.disconnected,
                        committed: false,
                    };
                    await_wire_operation(cx, &request.deadline, async {
                        self.transport.send_to_view(cx, frame).await
                    })
                    .await?;
                    if let Some(previous) = request.previous {
                        self.server_catalogs.cursors.remove(&previous);
                    }
                    if let Some((token, cursor)) = prepared.cursor {
                        self.server_catalogs.cursors.insert(token, cursor);
                    }
                    self.server_catalogs.omitted_sizes = self
                        .server_catalogs
                        .omitted_sizes
                        .saturating_add(prepared.omitted_sizes);
                    self.admission = admission;
                    guard.committed = true;
                    return Ok(());
                }
                self.send_frame(cx, frame).await?;
                if method == McpAppsRoutedMethod::Initialize {
                    self.admission
                        .initialization_response_committed()
                        .map_err(McpAppsHostError::Bridge)?;
                }
                self.admission
                    .complete_response(McpAppsBridgeDirection::ViewToHost, &id, &result)
                    .map_err(McpAppsHostError::Bridge)?;
                if let Some((response, declared_modes, view_tools_capability)) = initialization {
                    self.state.capabilities = Some(response.host_capabilities);
                    self.state.host_context = response.host_context;
                    self.state.view_display_modes = declared_modes;
                    self.state.view_tools_capability = view_tools_capability;
                }
                Ok(())
            }
            Err(error) => {
                let response = McpAppsJsonRpcEnvelope::Error {
                    id: id.clone(),
                    error: bridge_error_response(),
                };
                self.send_envelope(cx, response).await?;
                self.admission
                    .complete_error(McpAppsBridgeDirection::ViewToHost, &id)
                    .map_err(McpAppsHostError::Bridge)?;
                let _ = error;
                Ok(())
            }
        }
    }

    async fn dispatch_view_request(
        policy: &mut P,
        configuration: &McpAppsWireHostConfiguration,
        state: &mut McpAppsWireHostState,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<&Value>,
    ) -> Result<Value, McpAppsHostError> {
        match method {
            McpAppsRoutedMethod::Initialize => {
                let params: McpAppsPinnedInitializeParams = decode_params(params)?;
                serde_json::to_value(policy.initialize(&params, configuration).await)
                    .map_err(|error| McpAppsHostError::Transport(error.to_string()))
            }
            McpAppsRoutedMethod::Ping => Ok(json!({})),
            McpAppsRoutedMethod::SamplingCreateMessage => {
                let params: McpAppsSamplingParams = decode_params(params)?;
                let capability = state
                    .capabilities
                    .as_ref()
                    .and_then(|capabilities| capabilities.sampling.as_ref())
                    .ok_or_else(wire_policy_denied)?;
                if (params.tools.is_some() || params.tool_choice.is_some())
                    && capability.tools.is_none()
                {
                    return Err(wire_policy_denied());
                }
                wire_policy_checkpoint(cx, cancellation)?;
                let deadline = WireHostDeadline::new(cx);
                let sampled = await_wire_operation(cx, &deadline, async {
                    policy
                        .sampling_create_message(cx, cancellation, &params)
                        .await
                })
                .await?;
                wire_policy_checkpoint(cx, cancellation)?;
                McpAppsJsonRpcEnvelope::sampling_response_value(&params, &sampled)
                    .map_err(McpAppsHostError::Bridge)
            }
            McpAppsRoutedMethod::UpdateModelContext => {
                let raw =
                    params.ok_or(McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
                if raw.get("content").is_some_and(Value::is_null)
                    || raw.get("structuredContent").is_some_and(Value::is_null)
                {
                    return Err(McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams));
                }
                let params: McpAppsUpdateModelContextParams = decode_params(params)?;
                let modalities = state
                    .capabilities
                    .as_ref()
                    .and_then(|capabilities| capabilities.update_model_context.as_ref())
                    .ok_or_else(wire_policy_denied)?;
                if !permits_content(modalities, params.content.as_deref().unwrap_or(&[]))
                    || (params.structured_content.is_some()
                        && modalities.structured_content.is_none())
                {
                    return Err(wire_policy_denied());
                }
                wire_policy_checkpoint(cx, cancellation)?;
                policy
                    .update_model_context(cx, cancellation, &params)
                    .await?;
                // Callback success is the effect commit. Retain its accepted
                // value even if subsequent response delivery fails; a failed
                // send cannot undo a host effect or authorize its replay.
                state.model_context = Some(params);
                Ok(json!({}))
            }
            McpAppsRoutedMethod::RequestDisplayMode => {
                let params: McpAppsDisplayModeParams = decode_params(params)?;
                if !state.permits_mode(params.mode) {
                    return Err(wire_policy_denied());
                }
                wire_policy_checkpoint(cx, cancellation)?;
                let result = policy
                    .request_display_mode(cx, cancellation, params, state.host_context.display_mode)
                    .await?;
                if !state.permits_mode(result.mode) {
                    return Err(wire_policy_denied());
                }
                state.host_context.display_mode = Some(result.mode);
                encode_wire_host_request_params(result)
            }
            McpAppsRoutedMethod::OpenLink | McpAppsRoutedMethod::DownloadFile => {
                let capabilities = state.capabilities.as_ref().ok_or_else(wire_policy_denied)?;
                let permitted = if method == McpAppsRoutedMethod::OpenLink {
                    capabilities.open_links.is_some()
                } else {
                    capabilities.download_file.is_some()
                };
                if !permitted {
                    return Err(wire_policy_denied());
                }
                wire_policy_checkpoint(cx, cancellation)?;
                policy.operation(method, params).await
            }
            McpAppsRoutedMethod::Message => {
                let request: fastmcp_protocol::McpAppsMessageParams = decode_params(params)?;
                let modalities = state
                    .capabilities
                    .as_ref()
                    .and_then(|capabilities| capabilities.message.as_ref())
                    .ok_or_else(wire_policy_denied)?;
                if !permits_content(modalities, &request.content) {
                    return Err(wire_policy_denied());
                }
                wire_policy_checkpoint(cx, cancellation)?;
                policy.operation(method, params).await
            }
            method @ (McpAppsRoutedMethod::ToolsCall
            | McpAppsRoutedMethod::ResourcesRead
            | McpAppsRoutedMethod::ResourcesList
            | McpAppsRoutedMethod::ResourceTemplatesList
            | McpAppsRoutedMethod::PromptsList) => {
                if method != McpAppsRoutedMethod::PromptsList {
                    let capabilities =
                        state.capabilities.as_ref().ok_or_else(wire_policy_denied)?;
                    let permitted = if method == McpAppsRoutedMethod::ToolsCall {
                        capabilities.server_tools.is_some()
                    } else {
                        capabilities.server_resources.is_some()
                    };
                    if !permitted {
                        return Err(wire_policy_denied());
                    }
                }
                wire_policy_checkpoint(cx, cancellation)?;
                policy
                    .dispatch_reused_request(cx, cancellation, method, params.cloned())
                    .await
            }
            _ => Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidMethodDirection,
            )),
        }
    }

    fn matching_view_cancellation(
        admission: &McpAppsBridgeAdmission,
        request_id: &McpAppsJsonRpcRequestId,
        frame: &str,
    ) -> Result<Option<McpAppsCancelledControlParams>, McpAppsHostError> {
        let McpAppsJsonRpcEnvelope::Notification {
            method: McpAppsRoutedMethod::Cancelled,
            params,
        } = McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::ViewToHost, frame)
            .map_err(McpAppsHostError::Bridge)?
        else {
            return Ok(None);
        };
        let disposition = admission
            .admit_control(
                McpAppsBridgeDirection::ViewToHost,
                McpAppsRoutedMethod::Cancelled,
                params.as_ref(),
            )
            .map_err(McpAppsHostError::Bridge)?;
        let McpAppsControlDisposition::Bound(bound_id) = disposition else {
            return Ok(None);
        };
        if &bound_id != request_id {
            return Ok(None);
        }
        decode_params(params.as_ref()).map(Some)
    }

    fn commit_view_cancellation(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        // The forwarding future is already gone. Retire its correlation
        // before calling embedder code, including when that code fails or
        // unwinds, so later controls cannot repeat cancellation bookkeeping.
        self.admission
            .complete_error(McpAppsBridgeDirection::ViewToHost, request_id)
            .map_err(McpAppsHostError::Bridge)?;
        self.policy.cancelled(cx, request_id, params)
    }

    async fn handle_view_notification(
        &mut self,
        cx: &Cx,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
    ) -> Result<(), McpAppsHostError> {
        match method {
            McpAppsRoutedMethod::Progress => {
                let disposition = self
                    .admission
                    .admit_control(McpAppsBridgeDirection::ViewToHost, method, params.as_ref())
                    .map_err(McpAppsHostError::Bridge)?;
                if let McpAppsControlDisposition::Bound(request_id) = disposition {
                    let params: McpAppsProgressControlParams = decode_params(params.as_ref())?;
                    if let Some(entry) = self.host_requests.get_mut(&request_id) {
                        if entry
                            .last_progress
                            .is_none_or(|previous| params.progress > previous)
                        {
                            entry.last_progress = Some(params.progress);
                            entry.deadline.progress();
                        }
                    }
                    let mut callback_deadline = WireHostDeadline::new(cx);
                    if let Some(remaining) = self
                        .host_requests
                        .values()
                        .filter(|entry| !matches!(entry.state, WireHostRequestState::Complete(_)))
                        .map(|entry| {
                            entry
                                .deadline
                                .next()
                                .as_nanos()
                                .saturating_sub(entry.deadline.owner.now().as_nanos())
                        })
                        .min()
                    {
                        callback_deadline.absolute = callback_deadline
                            .absolute
                            .min(cx.now().saturating_add_nanos(remaining));
                    }
                    await_wire_operation(cx, &callback_deadline, async {
                        self.policy.progress(&request_id, &params).await
                    })
                    .await?;
                }
                return Ok(());
            }
            McpAppsRoutedMethod::Cancelled => {
                let disposition = self
                    .admission
                    .admit_control(McpAppsBridgeDirection::ViewToHost, method, params.as_ref())
                    .map_err(McpAppsHostError::Bridge)?;
                if let McpAppsControlDisposition::Bound(request_id) = disposition {
                    let params = decode_params(params.as_ref())?;
                    if !cancel_deferred_view_request(
                        &mut self.admission,
                        &mut self.deferred_view_frames,
                        &mut self.deferred_view_requests,
                        &params,
                    )? {
                        self.commit_view_cancellation(cx, &request_id, &params)?;
                    }
                }
                return Ok(());
            }
            _ => {}
        }
        if self.admission.lifecycle() != McpAppsBridgeLifecycle::Active {
            return Ok(());
        }
        if method == McpAppsRoutedMethod::AppToolsListChanged {
            if !self
                .state
                .view_tools_capability
                .as_ref()
                .is_some_and(|capability| capability.list_changed)
            {
                return Err(wire_policy_denied());
            }
            self.view_tools.clear();
            self.staged_view_tools = None;
            self.retire_view_tool_requests(cx, McpAppsHostRequestOutcome::CatalogChanged)
                .await?;
        }
        self.policy.notification(method, params.as_ref()).await?;
        if method == McpAppsRoutedMethod::RequestTeardown
            && self.policy.approve_view_teardown().await
        {
            self.begin_teardown(cx).await?;
        }
        Ok(())
    }

    /// Sends one active-phase Host-to-View request with an independent bridge
    /// correlation. `ui/resource-teardown` has stricter lifecycle handling,
    /// so callers must use [`Self::begin_teardown`] for that request.
    ///
    /// An optional progress token is bound before the frame commits. A View's
    /// matching `notifications/progress` is delivered to
    /// [`McpAppsWireHostPolicy::progress`] with this returned request ID.
    pub async fn send_host_request(
        &mut self,
        cx: &Cx,
        request: McpAppsHostRequest,
        progress_token: Option<McpAppsJsonRpcRequestId>,
    ) -> Result<McpAppsJsonRpcRequestId, McpAppsHostError> {
        expire_wire_host_requests(
            &mut self.admission,
            &mut self.host_requests,
            &mut self.staged_view_tools,
            &mut self.teardown_request,
        )?;
        if self.disconnected || self.admission.lifecycle() != McpAppsBridgeLifecycle::Active {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidLifecycle,
            ));
        }
        if self.host_requests.len() >= MAX_MCP_APPS_BRIDGE_IN_FLIGHT {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::TooManyInFlight,
            ));
        }
        let mut restart_pagination = false;
        let mut inherited_deadline = None;
        let operation_deadline = WireHostDeadline::new(cx);
        let state = match &request {
            McpAppsHostRequest::ToolsList(params) => {
                if self.state.view_tools_capability.is_none() {
                    return Err(wire_policy_denied());
                }
                if self
                    .host_requests
                    .values()
                    .any(|entry| matches!(entry.state, WireHostRequestState::List))
                {
                    return Err(McpAppsHostError::Bridge(
                        McpAppsBridgeError::TooManyInFlight,
                    ));
                }
                match &params.cursor {
                    Some(cursor)
                        if self
                            .staged_view_tools
                            .as_ref()
                            .is_some_and(|stage| &stage.next_cursor == cursor) =>
                    {
                        let mut deadline = self
                            .staged_view_tools
                            .as_ref()
                            .expect("matched live cursor")
                            .deadline
                            .clone();
                        deadline.progress();
                        inherited_deadline = Some(deadline);
                    }
                    Some(_) => return Err(invalid_view_result()),
                    None => restart_pagination = true,
                }
                WireHostRequestState::List
            }
            McpAppsHostRequest::CallTool(params) => {
                if self.state.view_tools_capability.is_none() {
                    return Err(wire_policy_denied());
                }
                let tool = self
                    .view_tools
                    .get(&params.name)
                    .cloned()
                    .ok_or_else(wire_policy_denied)?;
                let arguments = params.arguments.as_ref().map_or_else(
                    || json!({}),
                    |arguments| Value::Object(arguments.clone().into_iter().collect()),
                );
                admit_view_numbers(&arguments)?;
                tool.input_schema
                    .validate(&arguments)
                    .map_err(|_| invalid_view_result())?;
                if cx.checkpoint().is_err() {
                    return Err(McpAppsHostError::Core(McpError::request_cancelled()));
                }
                await_wire_operation(cx, &operation_deadline, async {
                    self.policy.approve_view_tool_call(cx, &tool, params).await
                })
                .await?;
                if cx.checkpoint().is_err() {
                    return Err(McpAppsHostError::Core(McpError::request_cancelled()));
                }
                WireHostRequestState::Call(tool)
            }
            McpAppsHostRequest::Ping(_) => WireHostRequestState::Ping,
            McpAppsHostRequest::ResourceTeardown(_) => {
                return Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::InvalidLifecycle,
                ));
            }
        };
        let (method, params) = wire_host_request_parts(request)?;
        let id = self
            .next_host_id
            .allocate()
            .map_err(McpAppsHostError::Bridge)?;
        let envelope = McpAppsJsonRpcEnvelope::Request {
            id: id.clone(),
            method,
            params,
            progress_token: progress_token.clone(),
        };
        let frame = envelope
            .encode(McpAppsBridgeDirection::HostToView)
            .map_err(McpAppsHostError::Bridge)?;
        let retained_bytes = frame.len()
            + match &state {
                WireHostRequestState::Call(tool) => view_tool_bytes(tool),
                _ => 0,
            };
        if self.retained_tool_bytes() + retained_bytes > MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::MessageTooLarge,
            ));
        }
        self.admission
            .admit_request(
                McpAppsBridgeDirection::HostToView,
                id.clone(),
                method,
                progress_token,
            )
            .map_err(McpAppsHostError::Bridge)?;
        let deadline = inherited_deadline.unwrap_or(operation_deadline);
        self.host_requests.insert(
            id.clone(),
            WireHostRequest {
                method,
                state,
                retained_bytes,
                deadline: deadline.clone(),
                last_progress: None,
            },
        );
        let mut guard = WireHostSendGuard {
            admission: &mut self.admission,
            requests: &mut self.host_requests,
            disconnected: &mut self.disconnected,
            id: Some(id.clone()),
        };
        let sent = await_wire_operation(cx, &deadline, async {
            self.transport.send_to_view(cx, frame).await
        })
        .await;
        if sent.is_ok() {
            guard.id = None;
        }
        drop(guard);
        if sent.is_err() {
            self.disconnect_view();
        } else if restart_pagination {
            self.staged_view_tools = None;
        } else if method == McpAppsRoutedMethod::ToolsList {
            if let Some(stage) = &mut self.staged_view_tools {
                stage.deadline = deadline;
            }
        }
        sent.map(|()| id)
    }

    /// Sends one active-phase Host-to-View notification through the closed
    /// JSON-RPC carrier.
    ///
    /// The bridge encodes only the direction-correct notification vocabulary.
    /// Progress must select a live View request's token, and a bound
    /// cancellation releases only the matching Host-originated request after
    /// carrier delivery commits.
    pub async fn send_notification(
        &mut self,
        cx: &Cx,
        notification: McpAppsHostNotification,
    ) -> Result<(), McpAppsHostError> {
        if self.disconnected {
            self.disconnect_view();
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidLifecycle,
            ));
        }
        if self.admission.lifecycle() != McpAppsBridgeLifecycle::Active {
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidLifecycle,
            ));
        }
        let (method, params) = wire_host_notification_parts(notification)?;
        if matches!(
            method,
            McpAppsRoutedMethod::ResourcesListChanged | McpAppsRoutedMethod::PromptsListChanged
        ) {
            // The producer has observed a new catalog revision even if the
            // subsequent notification send fails. Old handles cannot select it.
            self.server_catalogs.cursors.clear();
            self.invalidate_deferred_catalog_requests();
        }
        let merged_context = if method == McpAppsRoutedMethod::HostContextChanged {
            let mut merged = serde_json::to_value(&self.state.host_context)
                .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
            let additions = params
                .as_ref()
                .and_then(Value::as_object)
                .ok_or(McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
            let target = merged
                .as_object_mut()
                .ok_or(McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
            target.extend(
                additions
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
            // Validate the bounded complete retained state, not only the
            // smaller outgoing patch. Omitted fields keep their old values.
            McpAppsJsonRpcEnvelope::Notification {
                method,
                params: Some(merged.clone()),
            }
            .encode(McpAppsBridgeDirection::HostToView)
            .map_err(McpAppsHostError::Bridge)?;
            Some(decode_params::<McpAppsPinnedHostContext>(Some(&merged))?)
        } else {
            None
        };
        let control = match method {
            McpAppsRoutedMethod::Progress | McpAppsRoutedMethod::Cancelled => Some(
                self.admission
                    .admit_control(McpAppsBridgeDirection::HostToView, method, params.as_ref())
                    .map_err(McpAppsHostError::Bridge)?,
            ),
            _ => None,
        };
        self.send_envelope(cx, McpAppsJsonRpcEnvelope::Notification { method, params })
            .await?;
        if let Some(context) = merged_context {
            self.state.host_context = context;
        }
        if let (
            McpAppsRoutedMethod::Cancelled,
            Some(McpAppsControlDisposition::Bound(request_id)),
        ) = (method, control)
        {
            self.admission
                .complete_error(McpAppsBridgeDirection::HostToView, &request_id)
                .map_err(McpAppsHostError::Bridge)?;
            if let Some(entry) = self.host_requests.get_mut(&request_id) {
                if matches!(entry.state, WireHostRequestState::List) {
                    self.staged_view_tools = None;
                }
                entry.state = WireHostRequestState::Complete(McpAppsHostRequestOutcome::Cancelled);
                entry.retained_bytes = 0;
            }
        }
        Ok(())
    }

    /// Starts a Host-approved teardown. A failed carrier send restores the
    /// active admission state without dropping unrelated live correlations.
    pub async fn begin_teardown(&mut self, cx: &Cx) -> Result<(), McpAppsHostError> {
        if self.disconnected {
            self.disconnect_view();
            return Err(McpAppsHostError::Bridge(
                McpAppsBridgeError::InvalidLifecycle,
            ));
        }
        let id = self
            .next_host_id
            .allocate()
            .map_err(McpAppsHostError::Bridge)?;
        let request = McpAppsJsonRpcEnvelope::Request {
            id: id.clone(),
            method: McpAppsRoutedMethod::ResourceTeardown,
            params: Some(json!({})),
            progress_token: None,
        };
        let frame = request
            .encode(McpAppsBridgeDirection::HostToView)
            .map_err(McpAppsHostError::Bridge)?;
        self.admission
            .admit_request(
                McpAppsBridgeDirection::HostToView,
                id.clone(),
                McpAppsRoutedMethod::ResourceTeardown,
                None,
            )
            .map_err(McpAppsHostError::Bridge)?;
        self.admission
            .begin_teardown()
            .map_err(McpAppsHostError::Bridge)?;
        let deadline = WireHostDeadline::new(cx);
        self.teardown_request = Some((id.clone(), deadline.clone()));
        let sent = await_wire_operation(cx, &deadline, async {
            self.transport.send_to_view(cx, frame).await
        })
        .await;
        if sent.is_err() {
            self.teardown_request = None;
            self.admission
                .complete_error(McpAppsBridgeDirection::HostToView, &id)
                .map_err(McpAppsHostError::Bridge)?;
            self.admission
                .rollback_teardown()
                .map_err(McpAppsHostError::Bridge)?;
        } else {
            self.state.model_context = None;
            self.revoke_server_catalogs();
            self.deferred_view_frames.clear();
            for request_id in std::mem::take(&mut self.deferred_view_requests) {
                self.admission
                    .complete_error(McpAppsBridgeDirection::ViewToHost, &request_id)
                    .map_err(McpAppsHostError::Bridge)?;
            }
            self.view_tools.clear();
            self.staged_view_tools = None;
            for (request_id, entry) in &mut self.host_requests {
                if !matches!(entry.state, WireHostRequestState::Complete(_)) {
                    self.admission
                        .complete_error(McpAppsBridgeDirection::HostToView, request_id)
                        .map_err(McpAppsHostError::Bridge)?;
                    entry.state =
                        WireHostRequestState::Complete(McpAppsHostRequestOutcome::ViewClosed);
                    entry.retained_bytes = 0;
                }
            }
        }
        sent
    }

    async fn send_envelope(
        &mut self,
        cx: &Cx,
        envelope: McpAppsJsonRpcEnvelope,
    ) -> Result<(), McpAppsHostError> {
        let frame = envelope
            .encode(McpAppsBridgeDirection::HostToView)
            .map_err(McpAppsHostError::Bridge)?;
        self.send_frame(cx, frame).await
    }

    async fn send_frame(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
        // Encoding failures above never enter the carrier and leave the View
        // usable. Once delivery begins, an error or dropped future cannot
        // prove whether the peer observed this terminal/control frame.
        let mut guard = WireDeliveryGuard {
            disconnected: &mut self.disconnected,
            committed: false,
        };
        let sent = await_wire_operation(cx, &WireHostDeadline::new(cx), async {
            self.transport.send_to_view(cx, frame).await
        })
        .await;
        guard.committed = sent.is_ok();
        sent
    }
}

fn wire_host_request_parts(
    request: McpAppsHostRequest,
) -> Result<(McpAppsRoutedMethod, Option<Value>), McpAppsHostError> {
    match request {
        McpAppsHostRequest::ToolsList(params) => encode_wire_host_request_params(params)
            .map(|params| (McpAppsRoutedMethod::ToolsList, Some(params))),
        McpAppsHostRequest::CallTool(params) => encode_wire_host_request_params(params)
            .map(|params| (McpAppsRoutedMethod::ToolsCall, Some(params))),
        McpAppsHostRequest::Ping(params) => encode_wire_host_request_params(params)
            .map(|params| (McpAppsRoutedMethod::Ping, Some(params))),
        McpAppsHostRequest::ResourceTeardown(_) => Err(McpAppsHostError::Bridge(
            McpAppsBridgeError::InvalidLifecycle,
        )),
    }
}

fn wire_host_notification_parts(
    notification: McpAppsHostNotification,
) -> Result<(McpAppsRoutedMethod, Option<Value>), McpAppsHostError> {
    let optional_member = |name: &str, value: Option<Value>| {
        let mut params = serde_json::Map::new();
        if let Some(value) = value {
            params.insert(name.to_owned(), value);
        }
        Some(Value::Object(params))
    };
    match notification {
        McpAppsHostNotification::ToolInput { arguments } => Ok((
            McpAppsRoutedMethod::ToolInput,
            optional_member(
                "arguments",
                arguments.map(|arguments| Value::Object(arguments.into_iter().collect())),
            ),
        )),
        McpAppsHostNotification::ToolInputPartial { arguments } => Ok((
            McpAppsRoutedMethod::ToolInputPartial,
            optional_member(
                "arguments",
                arguments.map(|arguments| Value::Object(arguments.into_iter().collect())),
            ),
        )),
        McpAppsHostNotification::ToolResult(result) => Ok((
            McpAppsRoutedMethod::ToolResult,
            Some(
                serde_json::to_value(result)
                    .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?,
            ),
        )),
        McpAppsHostNotification::ToolCancelled { reason } => Ok((
            McpAppsRoutedMethod::ToolCancelled,
            optional_member("reason", reason.map(Value::String)),
        )),
        McpAppsHostNotification::HostContextChanged(context) => Ok((
            McpAppsRoutedMethod::HostContextChanged,
            Some(
                serde_json::to_value(context)
                    .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?,
            ),
        )),
        McpAppsHostNotification::ToolsListChanged => {
            Ok((McpAppsRoutedMethod::ToolsListChanged, None))
        }
        McpAppsHostNotification::ResourcesListChanged => {
            Ok((McpAppsRoutedMethod::ResourcesListChanged, None))
        }
        McpAppsHostNotification::PromptsListChanged => {
            Ok((McpAppsRoutedMethod::PromptsListChanged, None))
        }
        McpAppsHostNotification::Progress(progress) => {
            let progress_token = serde_json::from_value(progress.progress_token)
                .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
            Ok((
                McpAppsRoutedMethod::Progress,
                Some(
                    serde_json::to_value(McpAppsProgressControlParams {
                        progress_token,
                        progress: progress.progress,
                        total: progress.total,
                        message: None,
                    })
                    .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?,
                ),
            ))
        }
        McpAppsHostNotification::Cancelled(cancelled) => Ok((
            McpAppsRoutedMethod::Cancelled,
            Some(
                serde_json::to_value(McpAppsCancelledControlParams {
                    request_id: cancelled
                        .request_id
                        .map(|id| McpAppsJsonRpcRequestId::new(id.get()))
                        .transpose()
                        .map_err(McpAppsHostError::Bridge)?,
                    reason: cancelled.reason,
                })
                .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?,
            ),
        )),
    }
}

fn encode_wire_host_request_params<T: serde::Serialize>(
    value: T,
) -> Result<Value, McpAppsHostError> {
    serde_json::to_value(value).map_err(|error| McpAppsHostError::Transport(error.to_string()))
}

fn decode_params<T: serde::de::DeserializeOwned>(
    params: Option<&Value>,
) -> Result<T, McpAppsHostError> {
    let params = params.ok_or(McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
    serde_json::from_value(params.clone())
        .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))
}

fn bridge_error_response() -> McpAppsJsonRpcError {
    McpAppsJsonRpcError::try_new(-32_000, "MCP Apps request rejected".to_owned(), None)
        .expect("the fixed MCP Apps bridge error is bounded")
}

pub(crate) fn project_reused_core_result(
    method: McpAppsRoutedMethod,
    result: CoreResult,
) -> McpResult<Value> {
    let result = match (method, &result) {
        (
            McpAppsRoutedMethod::ToolsCall,
            CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }),
        ) => serde_json::to_value(&result.payload),
        #[cfg(feature = "tasks")]
        (
            McpAppsRoutedMethod::ToolsCall,
            CoreResult::Final(FinalCoreResult::ToolsCallTask { .. }),
        ) => {
            return Err(McpError::invalid_request(
                "MCP Apps bridge does not support Tasks or input-required results",
            ));
        }
        (
            McpAppsRoutedMethod::ToolsCall,
            CoreResult::Final(FinalCoreResult::ToolsCallInputRequired { .. }),
        )
        | (
            McpAppsRoutedMethod::ResourcesRead,
            CoreResult::Final(FinalCoreResult::ResourcesReadInputRequired { .. }),
        ) => {
            return Err(McpError::invalid_request(
                "MCP Apps bridge does not support Tasks or input-required results",
            ));
        }
        (
            McpAppsRoutedMethod::ResourcesRead,
            CoreResult::Final(FinalCoreResult::ResourcesRead { result, .. }),
        ) => serde_json::to_value(&result.payload),
        (
            McpAppsRoutedMethod::ResourcesList,
            CoreResult::Final(FinalCoreResult::ResourcesList { result, .. }),
        ) => serde_json::to_value(&result.payload),
        (
            McpAppsRoutedMethod::ResourceTemplatesList,
            CoreResult::Final(FinalCoreResult::ResourceTemplatesList { result, .. }),
        ) => serde_json::to_value(&result.payload),
        (
            McpAppsRoutedMethod::PromptsList,
            CoreResult::Final(FinalCoreResult::PromptsList { result, .. }),
        ) => serde_json::to_value(&result.payload),
        _ => {
            return Err(McpError::invalid_request(
                "Apps reused request received a contradictory selected-era core result",
            ));
        }
    }
    .map_err(|_| McpError::internal_error("Apps core result could not form a bridge response"))?;
    Ok(result)
}

// One serial View operation may retain one already-approved nonterminal Task.
// Dropping observation alone never grants cancellation: only the exact View
// control and its separate, current Host policy can arm this retained state.
#[derive(Default)]
pub(crate) struct AppsServerTaskCancellationState {
    #[cfg(feature = "tasks")]
    pending: Option<AppsServerTaskCancellation>,
}

#[cfg(feature = "tasks")]
struct AppsServerTaskCancellation {
    owner: Cx,
    cancellation: McpRequestCancellation,
    deadline: std::time::Instant,
    params: Value,
    task: crate::FinalTask,
    approved: bool,
}

impl AppsServerTaskCancellationState {
    pub(crate) fn clear(&mut self) {
        #[cfg(feature = "tasks")]
        {
            self.pending = None;
        }
    }

    #[cfg(feature = "tasks")]
    fn retain(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        params: &Value,
        task: &crate::FinalTask,
    ) {
        self.pending = matches!(
            task,
            crate::FinalTask::Working(_) | crate::FinalTask::InputRequired { .. }
        )
        .then(|| AppsServerTaskCancellation {
            owner: wire_caller_snapshot(cx),
            cancellation: cancellation.clone(),
            deadline,
            params: params.clone(),
            task: task.clone(),
            approved: false,
        });
    }

    #[cfg(feature = "tasks")]
    pub(crate) fn authorize<E: McpAppsWireHostEffects>(&mut self, cx: &Cx, effects: &mut E) {
        let Some(mut pending) = self.pending.take() else {
            return;
        };
        // An abandoned drive can leave a snapshot, but not the request-local
        // cancellation election. A later/foreign control cannot adopt it.
        if pending.approved || !pending.cancellation.is_cancel_requested() {
            return;
        }
        let owner = with_caller_context(cx, || wire_caller_snapshot(&pending.owner));
        let allowed = with_caller_context(&owner, || {
            if crate::check_mrtr_operation(&owner, None, pending.deadline).is_err()
                || crate::task_wait::admit_input_retention(&pending.task).is_err()
            {
                return false;
            }
            matches!(
                effects.approve_server_task_cancellation(&owner, &pending.params, &pending.task),
                Ok(true)
            ) && crate::check_mrtr_operation(&owner, None, pending.deadline).is_ok()
                && crate::task_wait::admit_input_retention(&pending.task).is_ok()
        });
        if allowed {
            let Some(cleanup_deadline) =
                std::time::Instant::now().checked_add(std::time::Duration::from_secs(5))
            else {
                return;
            };
            pending.owner = owner;
            pending.deadline = pending.deadline.min(cleanup_deadline);
            pending.approved = true;
            self.pending = Some(pending);
        }
    }

    #[cfg(feature = "tasks")]
    pub(crate) async fn settle<C: McpAppsServerInputClient + Send>(
        &mut self,
        client: &mut C,
    ) -> Result<(), McpAppsHostError> {
        // Consume before any asynchronous dispatch. Cancellation/response loss
        // cannot recreate this Task request; native request cleanup owns only
        // its transport correlation, never a second tasks/cancel attempt.
        let Some(pending) = self.pending.take().filter(|pending| pending.approved) else {
            return Ok(());
        };
        let owner = wire_caller_snapshot(&pending.owner);
        let cancellation = McpRequestCancellation::new();
        crate::guard_mrtr_operation(
            &owner,
            Some(&cancellation),
            pending.deadline,
            client.apps_operation_wait(),
            async {
                crate::task_wait::admit_input_retention(&pending.task)?;
                client
                    .cancel_apps_task(
                        &owner,
                        &cancellation,
                        pending.deadline,
                        pending.task.base().task_id.clone(),
                    )
                    .await
                    .map_err(McpAppsHostError::Core)
            },
        )
        .await
    }
}

// This adapter keeps the composition on the existing client request paths:
// they own fresh IDs, exact selected-era decoding, and transport cleanup on
// drop. The Host owns consent and one bounded MRTR/Task observation operation.
#[allow(async_fn_in_trait)]
pub(crate) trait McpAppsServerInputClient {
    fn apps_operation_wait(&self) -> crate::OperationWait {
        crate::OperationWait::External
    }

    fn prepare_apps_server_input(
        &self,
        cx: &Cx,
        params: Value,
    ) -> McpResult<(std::time::Instant, Value)>;

    async fn request_apps_server_input(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        method: &str,
        params: Value,
        allow_tasks: bool,
    ) -> McpResult<CoreResult>;

    #[cfg(feature = "tasks")]
    fn admit_apps_tasks(&self) -> McpResult<()>;

    #[cfg(feature = "tasks")]
    async fn get_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task_id: crate::FinalTaskId,
    ) -> McpResult<crate::FinalTask>;

    #[cfg(feature = "tasks")]
    async fn update_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task: &crate::FinalTask,
        responses: crate::FinalTaskInputResponses,
    ) -> McpResult<()>;

    #[cfg(feature = "tasks")]
    fn cancel_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task_id: crate::FinalTaskId,
    ) -> impl Future<Output = McpResult<()>> + Send;
}

#[cfg(feature = "tasks")]
pub(crate) fn admit_apps_task_discovery(
    discovery: &fastmcp_protocol::ServerDiscoverResult,
) -> McpResult<()> {
    crate::admit_final_tasks_result_discriminator(
        discovery,
        crate::OFFICIAL_TASKS_RESULT_DISCRIMINATOR,
    )?;
    for method in [crate::TASK_GET, crate::TASK_UPDATE] {
        crate::admit_final_tasks_discovery_surface(
            discovery,
            method,
            crate::ExtensionDirection::ClientToServer,
        )?;
    }
    Ok(())
}

#[cfg(unix)]
impl McpAppsServerInputClient for crate::Client {
    fn prepare_apps_server_input(
        &self,
        cx: &Cx,
        params: Value,
    ) -> McpResult<(std::time::Instant, Value)> {
        if !self.mcp_apps_active() {
            return Err(McpError::invalid_request(
                "MCP Apps reused methods require the current bilateral activation receipt",
            ));
        }
        Ok((
            crate::mrtr_operation_deadline(cx, self.timeout_policy)?,
            self.prepare_request_parameters(params)?,
        ))
    }

    async fn request_apps_server_input(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        method: &str,
        params: Value,
        allow_tasks: bool,
    ) -> McpResult<CoreResult> {
        #[cfg(feature = "tasks")]
        if allow_tasks {
            crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
            self.admit_apps_tasks()?;
            let parameters = self.with_final_tasks_client_capability(params)?;
            let request = self
                .prepared_core_request(method, &parameters)?
                .ok_or_else(|| McpError::invalid_params("Unsupported Apps Task request"))?;
            let parameters = request.encode_params().map_err(|_| {
                McpError::invalid_params("Invalid selected-era Apps Task parameters")
            })?;
            self.last_core_result_receipt = None;
            let received = self
                .send_yielding_prepared_request_until(
                    cx,
                    cancellation,
                    method,
                    parameters,
                    Some(deadline),
                )
                .await?;
            crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
            let (result, diagnostic) = crate::decode_core_result_with_cache_ttl_from_source(
                &request,
                &received.result,
                received.raw_result.as_deref(),
            )
            .map_err(|error| self.terminate_connection(error))?;
            self.last_core_result_receipt = Some(received.receipt);
            if let Some(diagnostic) = diagnostic {
                self.retain_final_cache_ttl_diagnostic(diagnostic);
            }
            return Ok(result);
        }
        #[cfg(not(feature = "tasks"))]
        let _ = allow_tasks;
        self.request_core_with_cx_until(cx, cancellation, method, params, Some(deadline))
            .await
    }

    #[cfg(feature = "tasks")]
    fn admit_apps_tasks(&self) -> McpResult<()> {
        admit_apps_task_discovery(self.server_discovery().ok_or_else(|| {
            McpError::invalid_request("Apps server Tasks require current discovery")
        })?)
    }

    #[cfg(feature = "tasks")]
    async fn get_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task_id: crate::FinalTaskId,
    ) -> McpResult<crate::FinalTask> {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        self.get_task_final_with_cx(cx, cancellation, task_id)
            .await
            .map(|result| result.task)
    }

    #[cfg(feature = "tasks")]
    async fn update_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task: &crate::FinalTask,
        responses: crate::FinalTaskInputResponses,
    ) -> McpResult<()> {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        self.update_task_final_with_cx(cx, cancellation, task, responses)
            .await
            .map(|_| ())
    }

    #[cfg(feature = "tasks")]
    async fn cancel_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task_id: crate::FinalTaskId,
    ) -> McpResult<()> {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        if !self.mcp_apps_active() {
            return Err(McpError::invalid_request(
                "Apps stdio connection is inactive",
            ));
        }
        self.cancel_task_final_with_cx(cx, cancellation, task_id)
            .await
            .map(|_| ())
    }
}

impl McpAppsServerInputClient for crate::HttpClient {
    fn prepare_apps_server_input(
        &self,
        cx: &Cx,
        params: Value,
    ) -> McpResult<(std::time::Instant, Value)> {
        if !self.mcp_apps_active() {
            return Err(McpError::invalid_request(
                "MCP Apps reused methods require the current bilateral activation receipt",
            ));
        }
        Ok((
            crate::mrtr_operation_deadline(cx, self.request_timeout_policy)?,
            self.core_request_parameters(&params)
                .map_err(|error| McpError::invalid_request(error.to_string()))?,
        ))
    }

    async fn request_apps_server_input(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        method: &str,
        params: Value,
        allow_tasks: bool,
    ) -> McpResult<CoreResult> {
        // The enclosing operation watchdog bounds every POST and callback.
        // Dropping the existing HTTP execution owns its cancellation cleanup.
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        if !matches!(method, "tools/list" | "tools/call") {
            return self
                .request_apps_uncached_core(cx, cancellation, method, params)
                .await;
        }
        use crate::http_executor::{ClientHttpConnection, ModernHttpResponseKind};

        let request_id = self
            .next_request_id()
            .map_err(|error| McpError::invalid_request(error.to_string()))?;
        let client = match &self.connection {
            ClientHttpConnection::Modern(client) => client,
            #[cfg(feature = "legacy-2024-11-05")]
            ClientHttpConnection::LegacySse(_) => {
                return Err(McpError::invalid_request(
                    "Apps server Tasks require modern HTTP",
                ));
            }
        };
        // Unlike the general convenience API, these requests stamp Tasks only
        // on a tool call whose originating Host approved Task creation. The
        // catalog always comes from the server: positive cached TTLs cannot
        // retain a later-revoked visibility grant for another View operation.
        let (request, response) = if method == "tools/list" {
            client
                .request_apps_tool_catalog_page(cx, request_id.clone(), params)
                .await
        } else {
            client
                .request_mrtr(cx, method, request_id.clone(), params, allow_tasks)
                .await
        }
        .map_err(|error| McpError::invalid_request(error.to_string()))?;
        let (mut response, result_source, _) = match response.metadata().kind() {
            ModernHttpResponseKind::Json => {
                let body = response
                    .read_to_end_with_cancellation(
                        cx,
                        cancellation,
                        crate::DEFAULT_FINAL_CACHE_MAX_BYTES,
                    )
                    .await
                    .map_err(|error| McpError::invalid_request(error.to_string()))?;
                crate::http_executor::admit_modern_json_response_body(
                    &body,
                    &request_id,
                    crate::DEFAULT_FINAL_CACHE_MAX_BYTES,
                )
                .map_err(|error| McpError::invalid_request(error.to_string()))?
            }
            ModernHttpResponseKind::Sse => {
                let mut observer = Self::final_http_notification_observer(
                    &mut self.final_result_cache,
                    &mut self.final_server_notifications,
                    &mut self.final_progress_notifications,
                );
                let (response, source, receipt, _, _) =
                    ClientHttpConnection::drain_modern_sse_json_response(
                        cx,
                        Some(cancellation),
                        response,
                        request_id,
                        crate::DEFAULT_FINAL_CACHE_MAX_BYTES,
                        Some(&mut observer),
                    )
                    .await
                    .map_err(|error| McpError::invalid_request(error.to_string()))?;
                (response, source, receipt)
            }
            _ => {
                return Err(McpError::invalid_request(
                    "Unexpected Apps core HTTP response",
                ));
            }
        };
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        if let Some(error) = response.error.take() {
            return Err(crate::json_rpc_error_to_mcp(error));
        }
        let raw = response
            .result
            .take()
            .ok_or_else(|| McpError::invalid_request("Apps core HTTP response has no result"))?;
        let (result, diagnostic) = crate::decode_core_result_with_cache_ttl_from_source(
            &request,
            &raw,
            result_source.as_deref(),
        )?;
        #[cfg(feature = "tasks")]
        if !allow_tasks
            && matches!(
                result,
                CoreResult::Final(FinalCoreResult::ToolsCallTask { .. })
            )
        {
            return Err(McpError::invalid_request(
                "Unapproved Apps Task result rejected",
            ));
        }
        if let Some(diagnostic) = diagnostic {
            crate::record_cache_ttl_diagnostic(&mut self.final_cache_ttl_diagnostics, diagnostic);
        }
        Ok(result)
    }

    #[cfg(feature = "tasks")]
    fn admit_apps_tasks(&self) -> McpResult<()> {
        admit_apps_task_discovery(&self.server_discovery().ok_or_else(|| {
            McpError::invalid_request("Apps server Tasks require current discovery")
        })?)
    }

    #[cfg(feature = "tasks")]
    async fn get_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task_id: crate::FinalTaskId,
    ) -> McpResult<crate::FinalTask> {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        self.get_final_task_snapshot(cx, task_id)
            .await
            .map_err(|error| McpError::invalid_request(error.to_string()))
    }

    #[cfg(feature = "tasks")]
    async fn update_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task: &crate::FinalTask,
        responses: crate::FinalTaskInputResponses,
    ) -> McpResult<()> {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        self.submit_final_task_input(cx, task, responses)
            .await
            .map(|_| ())
            .map_err(|error| McpError::invalid_request(error.to_string()))
    }

    #[cfg(feature = "tasks")]
    async fn cancel_apps_task(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: std::time::Instant,
        task_id: crate::FinalTaskId,
    ) -> McpResult<()> {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        if !self.mcp_apps_active() {
            return Err(McpError::invalid_request(
                "Apps HTTP connection is inactive",
            ));
        }
        self.cancel_final_task(cx, task_id)
            .await
            .map(|_| ())
            .map_err(|error| McpError::invalid_request(error.to_string()))
    }
}

struct AppsServerInputOperation<'operation, E> {
    cx: &'operation Cx,
    cancellation: &'operation McpRequestCancellation,
    deadline: std::time::Instant,
    method: McpAppsRoutedMethod,
    params: &'operation Value,
    capabilities: Value,
    driver: crate::MrtrDriver<'operation>,
    response_bytes: usize,
    effects: &'operation mut E,
    #[cfg(feature = "tasks")]
    task_cancellation: &'operation mut AppsServerTaskCancellationState,
}

impl<E: McpAppsWireHostEffects> AppsServerInputOperation<'_, E> {
    fn checkpoint(&self) -> McpResult<()> {
        crate::check_mrtr_operation(self.cx, Some(self.cancellation), self.deadline)
    }

    async fn resolve(
        &mut self,
        input_required: &fastmcp_protocol::InputRequiredResult,
    ) -> Result<Vec<u8>, McpAppsHostError> {
        self.checkpoint()?;
        self.driver.begin_continuation()?;
        self.driver.admit_input_responses(
            input_required
                .input_requests()
                .map_or(0, |requests| requests.members().len()),
        )?;
        // Admit the complete batch before any consent or model effect. Never
        // dispatch this View's embedded input to connection-wide callbacks.
        crate::admit_mrtr_input_required(&self.capabilities, input_required)?;
        let responses = crate::wait_for_mrtr_operation(
            self.cx,
            Some(self.cancellation),
            self.deadline,
            async {
                self.effects
                    .resolve_server_input(
                        self.cx,
                        self.cancellation,
                        self.method,
                        self.params,
                        input_required,
                    )
                    .await
            },
        )
        .await?;
        self.checkpoint()?;
        if input_required.input_requests().is_some() {
            responses
                .validate_against_input_required(input_required)
                .map_err(|_| {
                    McpError::invalid_params(
                        "Apps server input responses do not match the admitted round",
                    )
                })?;
        } else if !responses.is_empty() {
            return Err(McpError::invalid_params(
                "Apps state-only continuation cannot carry input responses",
            )
            .into());
        }
        let encoded = serde_json::to_vec(&responses)
            .map_err(|_| McpError::invalid_params("Apps server input could not serialize"))?;
        self.response_bytes = self.response_bytes.saturating_add(encoded.len());
        if self.response_bytes > fastmcp_protocol::MAX_MCP_APPS_BRIDGE_MESSAGE_BYTES {
            return Err(McpError::invalid_params(
                "Apps server input response byte budget exceeded",
            )
            .into());
        }
        Ok(encoded)
    }

    #[cfg(feature = "tasks")]
    async fn approve_task(&mut self, task: &crate::FinalTask) -> Result<(), McpAppsHostError> {
        self.task_cancellation.clear();
        self.checkpoint()?;
        if matches!(task, crate::FinalTask::InputRequired { .. }) {
            crate::task_wait::admit_input_retention(task)?;
        }
        crate::wait_for_mrtr_operation(self.cx, Some(self.cancellation), self.deadline, async {
            self.effects
                .approve_server_task(self.cx, self.cancellation, self.params, task)
                .await
        })
        .await?;
        self.checkpoint()?;
        if matches!(task, crate::FinalTask::InputRequired { .. }) {
            crate::task_wait::admit_input_retention(task)?;
        }
        self.task_cancellation
            .retain(self.cx, self.cancellation, self.deadline, self.params, task);
        Ok(())
    }

    #[cfg(feature = "tasks")]
    async fn observe_task<C: McpAppsServerInputClient>(
        &mut self,
        client: &mut C,
        policy: McpAppsServerTaskPolicy,
        mut task: crate::FinalTask,
    ) -> Result<Value, McpAppsHostError> {
        let task_id = task.base().task_id.clone();
        let created_at = task.base().created_at.clone();
        let mut snapshot_bytes = 0_usize;
        let mut polls = 0_usize;
        // Retain descriptors only after one acknowledged update. Re-observing
        // the same input key cannot repeat an effect or resend its response.
        let mut answered = BTreeMap::<String, Value>::new();
        loop {
            self.task_cancellation.clear();
            self.checkpoint()?;
            if task.base().task_id != task_id || task.base().created_at != created_at {
                return Err(McpError::invalid_request(
                    "Apps Task identity changed during observation",
                )
                .into());
            }
            snapshot_bytes = snapshot_bytes.saturating_add(
                serde_json::to_vec(&task)
                    .map_err(|_| McpError::invalid_request("Invalid Apps Task snapshot"))?
                    .len(),
            );
            if snapshot_bytes > policy.maximum_snapshot_bytes {
                return Err(
                    McpError::invalid_request("Apps Task snapshot byte budget exceeded").into(),
                );
            }
            // Validate even terminal snapshots' peer hints before policy or
            // publication. Huge/fractional wire integers cannot become waits.
            let peer_interval = task
                .base()
                .poll_interval_ms
                .as_ref()
                .map(|interval| {
                    interval
                        .try_as_millis()
                        .map(std::time::Duration::from_millis)
                        .map_err(|_| {
                            McpError::invalid_request(
                                "Apps Task poll interval is not representable",
                            )
                        })
                })
                .transpose()?
                .unwrap_or_default();
            let interval = peer_interval.max(policy.minimum_poll_interval);
            let interval_nanos = u64::try_from(interval.as_nanos())
                .map_err(|_| McpError::invalid_request("Apps Task poll interval is too large"))?;
            let next_poll = self.cx.now().saturating_add_nanos(interval_nanos);
            if let crate::FinalTask::InputRequired { input_requests, .. } = &task {
                // A stale input snapshot grants no Host consent or model
                // effect. Freeze finite retention into this operation's
                // monotonic deadline so a silent callback cannot outlive it
                // or gain more time from a later wall-clock rollback.
                if let Some(remaining) = crate::task_wait::input_retention_remaining(&task)? {
                    let now = std::time::Instant::now();
                    let remaining = remaining.min(self.deadline.saturating_duration_since(now));
                    self.deadline = now.checked_add(remaining).ok_or_else(|| {
                        McpError::invalid_request(
                            "Apps Task retention deadline is not representable",
                        )
                    })?;
                }
                // Capability admission precedes even the Host consent hook;
                // a forbidden sibling cannot hide behind an answered key.
                let all = apps_task_input_required(input_requests)?;
                crate::admit_mrtr_input_required(&self.capabilities, &all)?;
            }
            self.approve_task(&task).await?;
            match &task {
                crate::FinalTask::Completed { result, .. } => {
                    // The View receives only its ordinary Apps tool result,
                    // never the Task wrapper, handle, status or private state.
                    return serde_json::to_value(&result.result).map_err(|_| {
                        McpError::internal_error("Apps Task result could not serialize").into()
                    });
                }
                crate::FinalTask::Failed { .. } => {
                    return Err(McpError::invalid_request("Apps server Task failed").into());
                }
                crate::FinalTask::Cancelled(_) => return Err(McpError::request_cancelled().into()),
                crate::FinalTask::InputRequired { input_requests, .. } => {
                    let mut pending = fastmcp_protocol::TaskInputRequests::new();
                    let mut descriptors = BTreeMap::new();
                    for (key, request) in input_requests {
                        let descriptor = serde_json::to_value(request).map_err(|_| {
                            McpError::invalid_request("Invalid Apps Task input descriptor")
                        })?;
                        match answered.get(key) {
                            Some(previous) if previous != &descriptor => {
                                return Err(McpError::invalid_request(
                                    "Apps Task reused an answered input key",
                                )
                                .into());
                            }
                            Some(_) => {}
                            None => {
                                pending.insert(key.clone(), request.clone());
                                descriptors.insert(key.clone(), descriptor);
                            }
                        }
                    }
                    if !pending.is_empty() {
                        let input_required = apps_task_input_required(&pending)?;
                        let encoded = self.resolve(&input_required).await?;
                        let responses = serde_json::from_slice(&encoded).map_err(|_| {
                            McpError::invalid_params("Invalid Apps Task input responses")
                        })?;
                        self.approve_task(&task).await?;
                        crate::guard_mrtr_operation(
                            self.cx,
                            Some(self.cancellation),
                            self.deadline,
                            client.apps_operation_wait(),
                            client.update_apps_task(
                                self.cx,
                                self.cancellation,
                                self.deadline,
                                &task,
                                responses,
                            ),
                        )
                        .await?;
                        self.checkpoint()?;
                        answered.extend(descriptors);
                    }
                }
                crate::FinalTask::Working(_) => {}
            }
            if polls >= policy.maximum_polls {
                return Err(McpError::invalid_request("Apps Task poll budget exceeded").into());
            }
            if self.cx.now() < next_poll {
                if self.cx.timer_driver().is_none() {
                    return Err(McpAppsHostError::TimerUnavailable);
                }
                crate::wait_for_mrtr_operation(
                    self.cx,
                    Some(self.cancellation),
                    self.deadline,
                    async {
                        Sleep::new(next_poll).await;
                        Ok::<(), McpError>(())
                    },
                )
                .await?;
            }
            self.approve_task(&task).await?;
            polls += 1;
            task = crate::guard_mrtr_operation(
                self.cx,
                Some(self.cancellation),
                self.deadline,
                client.apps_operation_wait(),
                client.get_apps_task(self.cx, self.cancellation, self.deadline, task_id.clone()),
            )
            .await?;
        }
    }
}

#[cfg(feature = "tasks")]
fn apps_task_input_required(
    requests: &fastmcp_protocol::TaskInputRequests,
) -> McpResult<fastmcp_protocol::InputRequiredResult> {
    let invalid = || McpError::invalid_request("Invalid Apps Task input requests");
    let wire = serde_json::to_value(requests).map_err(|_| invalid())?;
    let fastmcp_protocol::ExactJsonValue::Object(requests) =
        fastmcp_protocol::exact_json_from_serde(&wire).map_err(|_| invalid())?
    else {
        return Err(invalid());
    };
    fastmcp_protocol::InputRequiredResult::new(
        Some(requests),
        None,
        fastmcp_protocol::ResultMeta::empty(),
    )
    .map_err(|_| invalid())
}

// A View's tool name selects only the current authorized catalog of the
// originating connection. No catalog or visibility decision survives this
// logical call: a later View call must observe a fresh catalog again. This
// check grants routing eligibility only; the ordinary tools/call request
// still traverses the server's current operation authorization and limits.
async fn admit_apps_server_tool<C: McpAppsServerInputClient>(
    client: &mut C,
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    deadline: std::time::Instant,
    name: &str,
    prepared_parameters: &Value,
) -> Result<(), McpAppsHostError> {
    let mut names = BTreeSet::new();
    let mut next_cursor = None;
    let mut remaining_bytes = MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES;
    let mut eligible = false;
    for _ in 0..MAX_APPS_CATALOG_PAGES {
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        let mut parameters = json!({});
        if let Some(meta) = prepared_parameters.get("_meta") {
            parameters["_meta"] = meta.clone();
        }
        if let Some(cursor) = next_cursor.take() {
            parameters["cursor"] = Value::String(cursor);
        }
        let result = client
            .request_apps_server_input(cx, cancellation, deadline, "tools/list", parameters, false)
            .await?;
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        // Charge the complete selected-era result, including open metadata
        // and siblings. Its codec already bounds each admitted page before
        // this cumulative catalog budget is applied.
        let bytes = result.encode().map_err(|_| wire_policy_denied())?.len();
        remaining_bytes = remaining_bytes
            .checked_sub(bytes)
            .ok_or_else(wire_policy_denied)?;
        let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = result else {
            return Err(wire_policy_denied());
        };
        let page = result.payload;
        if page.tools.len() > MAX_MCP_APPS_VIEW_TOOLS.saturating_sub(names.len()) {
            return Err(wire_policy_denied());
        }
        for tool in page.tools {
            crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
            if tool.name.is_empty()
                || tool.name.len() > fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES
                || !names.insert(tool.name.clone())
            {
                return Err(wire_policy_denied());
            }
            let metadata = tool.mcp_apps_metadata().map_err(|_| wire_policy_denied())?;
            if tool.name == name {
                // The pinned default applies even to ordinary tools without
                // any ui metadata. Explicit [] is different from omission.
                eligible = metadata.is_none_or(|metadata| {
                    metadata
                        .effective_visibility()
                        .contains(&fastmcp_protocol::McpAppsToolVisibility::App)
                });
            }
        }
        crate::check_mrtr_operation(cx, Some(cancellation), deadline)?;
        let Some(cursor) = page.next_cursor else {
            return if eligible {
                Ok(())
            } else {
                Err(wire_policy_denied())
            };
        };
        // Cursors are opaque continuations, including empty, repeated and
        // cyclic values. Only absence ends the catalog; the page, item, byte
        // and operation deadline budgets bound a nonterminating peer.
        if cursor.len() > MAX_APPS_CATALOG_CURSOR_BYTES {
            return Err(wire_policy_denied());
        }
        next_cursor = Some(cursor);
    }
    Err(wire_policy_denied())
}

pub(crate) async fn dispatch_apps_server_input<
    C: McpAppsServerInputClient,
    E: McpAppsWireHostEffects,
>(
    client: &mut C,
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    method: McpAppsRoutedMethod,
    params: Option<Value>,
    effects: &mut E,
    task_cancellation: &mut AppsServerTaskCancellationState,
) -> Result<Value, McpAppsHostError> {
    task_cancellation.clear();
    wire_policy_checkpoint(cx, cancellation)?;
    let params = params.ok_or_else(|| McpError::invalid_params("Apps request needs parameters"))?;
    let invalid = || McpError::invalid_params("Invalid Apps server-input request parameters");
    let core_method = match method {
        McpAppsRoutedMethod::ToolsCall => {
            serde_json::from_value::<fastmcp_protocol::McpAppsToolCallParams>(params.clone())
                .map_err(|_| invalid())?;
            "tools/call"
        }
        McpAppsRoutedMethod::ResourcesRead => {
            serde_json::from_value::<fastmcp_protocol::McpAppsResourceReadParams>(params.clone())
                .map_err(|_| invalid())?;
            "resources/read"
        }
        _ => return Err(invalid().into()),
    };
    let (deadline, original_parameters) = client.prepare_apps_server_input(cx, params.clone())?;
    let capabilities =
        original_parameters["_meta"][crate::FINAL_CLIENT_CAPABILITIES_META_KEY].clone();
    let driver = crate::MrtrDriver::new(
        cx,
        deadline,
        crate::MrtrDriverLimits::new(
            crate::MAX_MRTR_CONTINUATION_ROUNDS,
            crate::MAX_MRTR_TOTAL_INPUT_RESPONSES,
        )?,
    )?;
    let wait = client.apps_operation_wait();
    let result = crate::guard_mrtr_operation(cx, Some(cancellation), deadline, wait, async {
        if method == McpAppsRoutedMethod::ToolsCall {
            let request: fastmcp_protocol::McpAppsToolCallParams =
                serde_json::from_value(params.clone()).map_err(|_| invalid())?;
            admit_apps_server_tool(
                client,
                cx,
                cancellation,
                deadline,
                &request.name,
                &original_parameters,
            )
            .await?;
        }
        let mut operation = AppsServerInputOperation {
            cx,
            cancellation,
            deadline,
            method,
            params: &params,
            capabilities,
            driver,
            response_bytes: 0,
            effects,
            #[cfg(feature = "tasks")]
            task_cancellation: &mut *task_cancellation,
        };
        #[cfg(feature = "tasks")]
        let task_policy = if method == McpAppsRoutedMethod::ToolsCall {
            let policy = operation
                .effects
                .server_task_policy(cx, cancellation, &params)
                .await?;
            operation.checkpoint()?;
            if policy.is_some() {
                client.admit_apps_tasks()?;
            }
            policy
        } else {
            None
        };
        #[cfg(feature = "tasks")]
        let allow_tasks = task_policy.is_some();
        #[cfg(not(feature = "tasks"))]
        let allow_tasks = false;
        let mut parameters = original_parameters.clone();
        loop {
            operation.driver.before_request()?;
            operation.checkpoint()?;
            let result = client
                .request_apps_server_input(
                    cx,
                    cancellation,
                    deadline,
                    core_method,
                    parameters,
                    allow_tasks,
                )
                .await?;
            operation.checkpoint()?;
            #[cfg(feature = "tasks")]
            if let CoreResult::Final(FinalCoreResult::ToolsCallTask { result }) = result {
                let policy = task_policy.ok_or_else(wire_policy_denied)?;
                return operation.observe_task(client, policy, result.task).await;
            }
            let Some(input_required) = crate::mrtr_input_required_for_method(core_method, &result)
            else {
                return project_reused_core_result(method, result).map_err(McpAppsHostError::Core);
            };
            let encoded = operation.resolve(input_required).await?;
            let responses: crate::MrtrInputResponses = serde_json::from_slice(&encoded)
                .map_err(|_| McpError::invalid_params("Invalid Apps server input responses"))?;
            parameters = crate::mrtr_retry_parameters(
                original_parameters.clone(),
                input_required,
                responses,
            )?;
        }
    })
    .await;
    // Only abandonment after an admitted Task preserves the snapshot for the
    // immediate, matching View-cancellation hook. Every ordinary completion,
    // refusal or expiry destroys it before another request can adopt it.
    task_cancellation.clear();
    result
}

/// Concrete policy that forwards only standard-reused View methods through a
/// fresh selected-era core request on one live [`crate::Client`].
///
/// Each new View tool call first checks its exact name and Apps visibility in
/// that connection's current authorized catalog, bounded to 64 pages, 1,024
/// tools and one MiB. Missing, ambiguous or non-app-visible tools never reach
/// tool execution or consent callbacks. The same deadline and cancellation
/// owner cover discovery, consent and any operation continuations.
/// Native stdio tool forwarding requires the Unix cancellation-aware adapter;
/// other platforms refuse these calls before contacting the server.
pub struct McpAppsClientWirePolicy<'client> {
    client: &'client mut crate::Client,
    task_cancellation: AppsServerTaskCancellationState,
    // Outlives a dropped process_next future. Only a forwarding operation
    // can leave a stdio control to flush before the next View read.
    stdio_cleanup_pending: bool,
}

impl<'client> McpAppsClientWirePolicy<'client> {
    pub(crate) fn new(client: &'client mut crate::Client) -> Self {
        Self {
            client,
            task_cancellation: AppsServerTaskCancellationState::default(),
            stdio_cleanup_pending: false,
        }
    }
}

impl McpAppsWireHostPolicy for McpAppsClientWirePolicy<'_> {
    fn cancelled(
        &mut self,
        _cx: &Cx,
        _request_id: &McpAppsJsonRpcRequestId,
        _params: &McpAppsCancelledControlParams,
    ) -> Result<(), McpAppsHostError> {
        // `handle_view_request` drops the request-owned execution before this
        // immediate hook commits bridge cancellation. Servicing the shared
        // executor here turns that drop into its one bounded upstream
        // cancellation control without reading the stdio response stream again.
        self.client
            .service_multiplexed_stdio()
            .map_err(McpAppsHostError::Core)
    }

    fn cancelled_with_effects<E: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
        effects: &mut E,
    ) -> Result<(), McpAppsHostError> {
        let forwarding = self.cancelled(cx, request_id, params);
        let observation = effects.cancelled(cx, request_id, params);
        forwarding.and(observation)?;
        #[cfg(feature = "tasks")]
        self.task_cancellation.authorize(cx, effects);
        Ok(())
    }

    fn transport_cleanup(&mut self) -> McpAppsWireHostCleanup<'_> {
        if !self.stdio_cleanup_pending {
            return McpAppsWireHostCleanup::default();
        }
        McpAppsWireHostCleanup::native(async move {
            // A deadline or abandoned drive skips the explicit cancellation
            // hook. Service releases queued by Drop without reading a frame
            // or granting permission to cancel a remote Task.
            self.client.service_multiplexed_stdio()?;
            #[cfg(all(unix, feature = "tasks"))]
            self.task_cancellation.settle(self.client).await?;
            #[cfg(not(all(unix, feature = "tasks")))]
            self.task_cancellation.clear();
            self.stdio_cleanup_pending = false;
            Ok(())
        })
    }

    async fn dispatch_reused_request(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
    ) -> Result<Value, McpAppsHostError> {
        self.dispatch_reused_request_with_effects(cx, cancellation, method, params, &mut ())
            .await
    }

    async fn dispatch_reused_request_with_effects<E: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
        effects: &mut E,
    ) -> Result<Value, McpAppsHostError> {
        #[cfg(not(unix))]
        let _ = effects;
        self.stdio_cleanup_pending = true;
        let result = match method {
            #[cfg(unix)]
            McpAppsRoutedMethod::ToolsCall | McpAppsRoutedMethod::ResourcesRead => {
                dispatch_apps_server_input(
                    self.client,
                    cx,
                    cancellation,
                    method,
                    params,
                    effects,
                    &mut self.task_cancellation,
                )
                .await
            }
            // The portable fallback cannot enforce catalog visibility.
            #[cfg(not(unix))]
            McpAppsRoutedMethod::ToolsCall => Err(wire_policy_denied()),
            _ => self
                .client
                .forward_mcp_apps_reused_core(cx, cancellation, method, params)
                .await
                .map_err(McpAppsHostError::Core),
        };
        // An inner deadline may have dropped a pending MRTR request.
        self.stdio_cleanup_pending = result.is_err();
        result
    }
}

/// HTTP counterpart to [`McpAppsClientWirePolicy`]. Its forwarding path uses
/// the ready connection's fresh request-ID allocator and selected-era decoder.
pub struct McpAppsHttpClientWirePolicy<'client> {
    client: &'client mut crate::HttpClient,
    task_cancellation: AppsServerTaskCancellationState,
}

impl<'client> McpAppsHttpClientWirePolicy<'client> {
    pub(crate) fn new(client: &'client mut crate::HttpClient) -> Self {
        Self {
            client,
            task_cancellation: AppsServerTaskCancellationState::default(),
        }
    }
}

impl McpAppsWireHostPolicy for McpAppsHttpClientWirePolicy<'_> {
    fn cancelled_with_effects<E: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        request_id: &McpAppsJsonRpcRequestId,
        params: &McpAppsCancelledControlParams,
        effects: &mut E,
    ) -> Result<(), McpAppsHostError> {
        let forwarding = self.cancelled(cx, request_id, params);
        let observation = effects.cancelled(cx, request_id, params);
        forwarding.and(observation)?;
        #[cfg(feature = "tasks")]
        self.task_cancellation.authorize(cx, effects);
        Ok(())
    }

    fn transport_cleanup(&mut self) -> McpAppsWireHostCleanup<'_> {
        #[cfg(feature = "tasks")]
        {
            McpAppsWireHostCleanup::native(self.task_cancellation.settle(self.client))
        }
        #[cfg(not(feature = "tasks"))]
        {
            self.task_cancellation.clear();
            McpAppsWireHostCleanup::default()
        }
    }

    async fn dispatch_reused_request(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
    ) -> Result<Value, McpAppsHostError> {
        if matches!(
            method,
            McpAppsRoutedMethod::ToolsCall | McpAppsRoutedMethod::ResourcesRead
        ) {
            return dispatch_apps_server_input(
                self.client,
                cx,
                cancellation,
                method,
                params,
                &mut (),
                &mut self.task_cancellation,
            )
            .await;
        }
        self.client
            .forward_mcp_apps_reused_core(cx, cancellation, method, params)
            .await
            .map_err(McpAppsHostError::Core)
    }

    async fn dispatch_reused_request_with_effects<E: McpAppsWireHostEffects>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        method: McpAppsRoutedMethod,
        params: Option<Value>,
        effects: &mut E,
    ) -> Result<Value, McpAppsHostError> {
        if matches!(
            method,
            McpAppsRoutedMethod::ToolsCall | McpAppsRoutedMethod::ResourcesRead
        ) {
            dispatch_apps_server_input(
                self.client,
                cx,
                cancellation,
                method,
                params,
                effects,
                &mut self.task_cancellation,
            )
            .await
        } else {
            self.dispatch_reused_request(cx, cancellation, method, params)
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use fastmcp_core::{McpErrorCode, block_on};
    // Test-module only: the three sampling-capability constructions below are
    // all inside `#[cfg(test)]`, so importing this at file scope would be an
    // unused import in a non-test build and the workspace lints at -D warnings.
    use fastmcp_protocol::McpAppsSamplingCapability;
    use fastmcp_protocol::extensions::{
        ClientExtensionDiscovery, ExtensionDescriptorRegistry, ExtensionLocalEnablement,
        ExtensionSettings, ServerExtensionDiscovery, official_mcp_apps_empty_server_settings,
        official_mcp_apps_negotiation_resolver, register_official_mcp_apps_extension,
    };
    use fastmcp_protocol::protocol_policy::ProtocolEra;
    use fastmcp_protocol::{
        CoreRequest, FINAL_PROTOCOL_VERSION, McpAppsBridgeImplementation,
        McpAppsDownloadFileParams, McpAppsHostNotification, McpAppsMessageParams,
        McpAppsMessageRole, McpAppsOpenLinkParams, McpAppsProgressNotification,
        McpAppsToolCallParams, McpAppsToolResult, McpAppsUpdateModelContextParams,
        McpAppsViewCapabilities,
    };
    use serde_json::json;

    fn catalog_binding() -> McpAppsCatalogBinding {
        McpAppsCatalogBinding {
            view_id: "catalog-view".into(),
            resource_uri: "ui://catalog/view".into(),
            origin: "https://view.example".into(),
            principal_id: "principal-7".into(),
            server_id: "server-9".into(),
            revision: "revision-1".into(),
        }
    }

    fn catalog_page(method: McpAppsRoutedMethod, cursor: Option<&str>) -> Value {
        let (key, item) = match method {
            McpAppsRoutedMethod::ResourcesList => {
                ("resources", json!({"name":"entry", "uri":"test://entry"}))
            }
            McpAppsRoutedMethod::ResourceTemplatesList => (
                "resourceTemplates",
                json!({"name":"entry", "uriTemplate":"test://{entry}"}),
            ),
            McpAppsRoutedMethod::PromptsList => ("prompts", json!({"name":"entry"})),
            _ => panic!("catalog fixture requires a list method"),
        };
        let mut page = json!({"ttlMs":1000,"cacheScope":"private"});
        page[key] = json!([item]);
        if let Some(cursor) = cursor {
            page["nextCursor"] = json!(cursor);
        }
        page
    }

    struct CatalogPolicy {
        observed: Vec<(McpAppsRoutedMethod, Value)>,
        responses: VecDeque<Result<Value, McpAppsHostError>>,
        pending: bool,
    }

    impl McpAppsWireHostPolicy for CatalogPolicy {
        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            self.observed
                .push((method, params.unwrap_or_else(|| json!({}))));
            if self.pending {
                std::future::pending().await
            } else {
                self.responses
                    .pop_front()
                    .expect("unexpected downstream catalog request")
            }
        }
    }

    async fn catalog_host(
        cx: &Cx,
    ) -> (
        McpAppsWireHost<McpAppsInMemoryWireHostTransport, CatalogPolicy>,
        McpAppsInMemoryWireViewTransport,
    ) {
        let (transport, mut view) = mcp_apps_in_memory_wire_pair(128);
        let mut host = McpAppsWireHost::new_negotiated(
            transport,
            wire_configuration(),
            CatalogPolicy {
                observed: Vec::new(),
                responses: VecDeque::new(),
                pending: false,
            },
            activation_proof(),
        );
        host.bind_server_catalogs(catalog_binding(), true).unwrap();
        activate_stateful_wire_host(&mut host, &mut view, cx, None).await;
        (host, view)
    }

    #[test]
    fn catalog_cursor_public_round_trip_all_methods() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = catalog_host(&cx).await;
            for (method, name, upstream) in [
                (
                    McpAppsRoutedMethod::ResourcesList,
                    "resources/list",
                    " private upstream / + ",
                ),
                (
                    McpAppsRoutedMethod::ResourceTemplatesList,
                    "resources/templates/list",
                    "",
                ),
                (
                    McpAppsRoutedMethod::PromptsList,
                    "prompts/list",
                    "opaque-prompt-cursor",
                ),
            ] {
                let first = catalog_page(method, Some(upstream));
                host.policy.responses.push_back(Ok(first.clone()));
                let response =
                    stateful_wire_request(&mut host, &mut view, &cx, "page-one", name, json!({}))
                        .await;
                assert_eq!(response["id"], "page-one");
                let token = response["result"]["nextCursor"]
                    .as_str()
                    .expect("Host issued continuation")
                    .to_owned();
                assert_eq!(token.len(), 64);
                assert_ne!(token, upstream);
                let mut expected = first;
                expected["nextCursor"] = json!(token);
                assert_eq!(
                    response["result"], expected,
                    "all non-cursor cache/result fields survive"
                );
                host.policy
                    .responses
                    .push_back(Ok(catalog_page(method, None)));
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "page-two",
                    name,
                    json!({"cursor":token}),
                )
                .await;
                assert_eq!(response["result"], catalog_page(method, None));
                assert_eq!(
                    host.policy.observed.last().unwrap(),
                    &(method, json!({"cursor":upstream}))
                );
                assert!(host.server_catalogs.cursors.is_empty());
            }
            assert_eq!(host.policy.observed.len(), 6);
        });
    }

    #[test]
    fn catalog_cursor_wrong_owner_method_and_replay_reject_before_forwarding() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = catalog_host(&cx).await;
            let (mut other, mut other_view) = catalog_host(&cx).await;
            host.policy.responses.push_back(Ok(catalog_page(
                McpAppsRoutedMethod::ResourcesList,
                Some("upstream-secret"),
            )));
            let page = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "first",
                "resources/list",
                json!({}),
            )
            .await;
            let token = page["result"]["nextCursor"].as_str().unwrap().to_owned();
            for (name, candidate) in [
                ("prompts/list", token.clone()),
                ("resources/list", "upstream-secret".into()),
                ("resources/list", format!("{token}0")),
            ] {
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "wrong",
                    name,
                    json!({"cursor":candidate}),
                )
                .await;
                assert!(response.get("error").is_some());
                assert_eq!(host.policy.observed.len(), 1);
                assert!(host.server_catalogs.cursors.contains_key(&token));
            }
            let response = stateful_wire_request(
                &mut other,
                &mut other_view,
                &cx,
                "foreign",
                "resources/list",
                json!({"cursor":token}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert!(
                other.policy.observed.is_empty(),
                "identical binding strings do not share a Host owner"
            );
            host.policy
                .responses
                .push_back(Ok(catalog_page(McpAppsRoutedMethod::ResourcesList, None)));
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "next",
                "resources/list",
                json!({"cursor":token}),
            )
            .await;
            assert!(response.get("result").is_some());
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "replay",
                "resources/list",
                json!({"cursor":token}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert_eq!(host.policy.observed.len(), 2);
            other.revoke_server_catalogs();
            let response = stateful_wire_request(
                &mut other,
                &mut other_view,
                &cx,
                "unbound",
                "resources/list",
                json!({}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert!(other.policy.observed.is_empty());
            other
                .bind_server_catalogs(catalog_binding(), false)
                .unwrap();
            let response = stateful_wire_request(
                &mut other,
                &mut other_view,
                &cx,
                "unapproved-prompts",
                "prompts/list",
                json!({}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert!(other.policy.observed.is_empty());
        });
    }

    #[test]
    fn catalog_cursor_rebind_expiry_and_change_invalidate() {
        block_on(async {
            let cx = Cx::for_testing();
            for changed in [
                "same",
                "view",
                "resource",
                "origin",
                "principal",
                "server",
                "revision",
                "expiry",
                "notification",
            ] {
                let (mut host, mut view) = catalog_host(&cx).await;
                host.policy.responses.push_back(Ok(catalog_page(
                    McpAppsRoutedMethod::ResourcesList,
                    Some("private"),
                )));
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "first",
                    "resources/list",
                    json!({}),
                )
                .await;
                let token = response["result"]["nextCursor"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let mut binding = catalog_binding();
                match changed {
                    "view" => binding.view_id.push('2'),
                    "resource" => binding.resource_uri.push('2'),
                    "origin" => binding.origin.push('2'),
                    "principal" => binding.principal_id.push('2'),
                    "server" => binding.server_id.push('2'),
                    "revision" => binding.revision.push('2'),
                    "expiry" => {
                        host.server_catalogs
                            .cursors
                            .get_mut(&token)
                            .unwrap()
                            .deadline
                            .absolute = Time::ZERO;
                    }
                    "notification" => {
                        host.send_notification(&cx, McpAppsHostNotification::ResourcesListChanged)
                            .await
                            .unwrap();
                        let _ = view.receive_from_host(&cx).await.unwrap();
                    }
                    _ => {}
                }
                if !matches!(changed, "expiry" | "notification") {
                    host.bind_server_catalogs(binding, true).unwrap();
                }
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "stale",
                    "resources/list",
                    json!({"cursor":token}),
                )
                .await;
                assert!(response.get("error").is_some(), "{changed}");
                assert_eq!(host.policy.observed.len(), 1, "{changed}");
            }
        });
    }

    #[test]
    fn catalog_cursor_rebind_fences_deferred_page_requests() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = catalog_host(&cx).await;
            let ping = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","id":"old-page","method":"resources/list","params":{}})
                    .to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.deferred_view_requests.len(), 1);
            host.bind_server_catalogs(catalog_binding(), true).unwrap();
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","id":ping,"result":{}}).to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            host.process_next(&cx).await.unwrap();
            let response: Value =
                serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
            assert_eq!(response["id"], "old-page");
            assert!(response.get("error").is_some());
            assert!(
                host.policy.observed.is_empty(),
                "a request admitted before rebind cannot borrow the new authority"
            );
            assert!(host.server_catalogs.invalidated_requests.is_empty());
            host.policy
                .responses
                .push_back(Ok(catalog_page(McpAppsRoutedMethod::ResourcesList, None)));
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "new-page",
                "resources/list",
                json!({}),
            )
            .await;
            assert!(response.get("result").is_some());
            assert_eq!(host.policy.observed.len(), 1);
        });
    }

    #[test]
    fn catalog_cursor_failed_page_and_cancellation_preserve_continuation() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let (mut host, mut view) = catalog_host(&cx).await;
            host.policy.responses.push_back(Ok(catalog_page(McpAppsRoutedMethod::ResourcesList, Some("private"))));
            let response = stateful_wire_request(&mut host, &mut view, &cx, "first", "resources/list", json!({})).await;
            let token = response["result"]["nextCursor"].as_str().unwrap().to_owned();
            host.policy.responses.push_back(Err(wire_policy_denied()));
            let response = stateful_wire_request(&mut host, &mut view, &cx, "failure", "resources/list", json!({"cursor":token})).await;
            assert!(response.get("error").is_some());
            assert!(host.server_catalogs.cursors.contains_key(&token));
            host.policy.pending = true;
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":"cancelled-page","method":"resources/list","params":{"cursor":token}}).to_string()).await.unwrap();
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"cancelled-page"}}).to_string()).await.unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(host.server_catalogs.cursors.contains_key(&token));
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            host.policy.pending = false;
            host.policy.responses.push_back(Ok(catalog_page(McpAppsRoutedMethod::ResourcesList, None)));
            let response = stateful_wire_request(&mut host, &mut view, &cx, "retry", "resources/list", json!({"cursor":token})).await;
            assert_eq!(response["id"], "retry", "cancelled request emitted no stray response");
            assert_eq!(response["result"], catalog_page(McpAppsRoutedMethod::ResourcesList, None));
            assert!(host.server_catalogs.cursors.is_empty());
        });
    }

    #[test]
    fn catalog_cursor_projection_and_capacity_abort_without_exposure() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = catalog_host(&cx).await;
            let mut page = catalog_page(McpAppsRoutedMethod::ResourcesList, Some("private"));
            page["resources"][0]["size"] = json!(9_007_199_254_740_992_u64);
            host.policy.responses.push_back(Ok(page));
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "size",
                "resources/list",
                json!({}),
            )
            .await;
            assert!(response["result"]["resources"][0].get("size").is_none());
            assert_eq!(host.omitted_catalog_size_hints(), 1);
            let token = response["result"]["nextCursor"]
                .as_str()
                .unwrap()
                .to_owned();
            for invalid in ["number", "prompt-title", "annotation", "timestamp"] {
                let method = if invalid == "prompt-title" {
                    McpAppsRoutedMethod::PromptsList
                } else {
                    McpAppsRoutedMethod::ResourcesList
                };
                let mut page = catalog_page(method, Some("never-exposed"));
                match invalid {
                    "number" => {
                        page["resources"][0]["_meta"] = json!({"unsafe":9_007_199_254_740_992_u64});
                    }
                    "prompt-title" => {
                        page["prompts"][0]["arguments"] =
                            json!([{"name":"argument","title":"SDK would strip"}]);
                    }
                    "annotation" => {
                        page["resources"][0]["annotations"] = json!({"example.com/custom":true});
                    }
                    _ => {
                        page["resources"][0]["annotations"] =
                            json!({"lastModified":"2026-02-29T12:34Z"});
                    }
                }
                host.policy.responses.push_back(Ok(page));
                let name = if invalid == "prompt-title" {
                    "prompts/list"
                } else {
                    "resources/list"
                };
                let response =
                    stateful_wire_request(&mut host, &mut view, &cx, "invalid", name, json!({}))
                        .await;
                assert!(response.get("error").is_some(), "{invalid}");
                assert!(!response.to_string().contains("never-exposed"));
                assert_eq!(host.server_catalogs.cursors.len(), 1);
                assert!(host.server_catalogs.cursors.contains_key(&token));
            }
            for timestamp in [
                "0000-02-29T00:00Z",
                "2024-02-29T23:59:59.123+23:59",
                "2026-01-01T12:34-00:00",
            ] {
                let mut page = catalog_page(McpAppsRoutedMethod::ResourcesList, None);
                page["resources"][0]["annotations"] = json!({"lastModified":timestamp});
                host.policy.responses.push_back(Ok(page.clone()));
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "timestamp",
                    "resources/list",
                    json!({}),
                )
                .await;
                assert_eq!(response["result"], page);
            }
            for index in 1..MAX_APPS_CATALOG_CURSORS {
                host.policy.responses.push_back(Ok(catalog_page(
                    McpAppsRoutedMethod::ResourcesList,
                    Some("private"),
                )));
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    &format!("capacity-{index}"),
                    "resources/list",
                    json!({}),
                )
                .await;
                assert!(response.get("result").is_some());
            }
            host.policy.responses.push_back(Ok(catalog_page(
                McpAppsRoutedMethod::ResourcesList,
                Some("private"),
            )));
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "overflow",
                "resources/list",
                json!({}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert_eq!(host.server_catalogs.cursors.len(), MAX_APPS_CATALOG_CURSORS);
            host.deferred_view_frames
                .push_back("x".repeat(MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES));
            let binding = host.server_catalogs.binding.clone();
            assert!(host.bind_server_catalogs(catalog_binding(), true).is_err());
            assert_eq!(host.server_catalogs.binding, binding);
            assert!(host.server_catalogs.cursors.contains_key(&token));
        });
    }

    #[test]
    fn catalog_cursor_failed_send_fences_host() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                FailableWireTransport {
                    inner: transport,
                    fail: false,
                },
                wire_configuration(),
                CatalogPolicy {
                    observed: Vec::new(),
                    responses: VecDeque::new(),
                    pending: false,
                },
                activation_proof(),
            );
            host.bind_server_catalogs(catalog_binding(), true).unwrap();
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            host.policy.responses.push_back(Ok(catalog_page(
                McpAppsRoutedMethod::ResourcesList,
                Some("private"),
            )));
            host.transport.fail = true;
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","id":"page","method":"resources/list","params":{}})
                    .to_string(),
            )
            .await
            .unwrap();
            assert!(host.process_next(&cx).await.is_err());
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
            assert!(host.server_catalogs.cursors.is_empty());
            assert!(host.bind_server_catalogs(catalog_binding(), true).is_err());
            assert!(host.process_next(&cx).await.is_err());
            assert_eq!(host.policy.observed.len(), 1);
        });
    }

    async fn public_catalog_pages<P: McpAppsWireHostPolicy>(
        cx: &Cx,
        host: &mut McpAppsWireHost<McpAppsInMemoryWireHostTransport, P>,
        view: &mut McpAppsInMemoryWireViewTransport,
    ) {
        host.bind_server_catalogs(catalog_binding(), true).unwrap();
        activate_stateful_wire_host(host, view, cx, None).await;
        for (method, name) in [
            (McpAppsRoutedMethod::ResourcesList, "resources/list"),
            (
                McpAppsRoutedMethod::ResourceTemplatesList,
                "resources/templates/list",
            ),
            (McpAppsRoutedMethod::PromptsList, "prompts/list"),
        ] {
            let first = stateful_wire_request(host, view, cx, "view-first", name, json!({})).await;
            let token = first["result"]["nextCursor"]
                .as_str()
                .expect("real server page issues Host continuation")
                .to_owned();
            assert_ne!(token, "upstream-cursor");
            assert!(!first.to_string().contains("upstream-cursor"));
            let wrong = stateful_wire_request(
                host,
                view,
                cx,
                "view-tampered",
                name,
                json!({"cursor":format!("{token}x")}),
            )
            .await;
            assert!(
                wrong.get("error").is_some(),
                "tampering must not create a real server request"
            );
            let second =
                stateful_wire_request(host, view, cx, "view-second", name, json!({"cursor":token}))
                    .await;
            assert_eq!(second["id"], "view-second");
            assert_eq!(second["result"], catalog_page(method, None));
        }
    }

    #[cfg(unix)]
    #[test]
    fn dropped_stdio_catalog_drive_flushes_before_next_view_frame() {
        use std::io::Read;

        let script = r#"
IFS= read -r catalog || exit 10
case "$catalog" in *'"method":"resources/list"'*'"id":2'*) ;; *) exit 11 ;; esac
printf T >&2
IFS= read -r control || exit 12
printf '%s\n' "$control" >&2
IFS= read -r fresh || exit 13
case "$fresh" in *'"method":"resources/list"'*'"id":3'*) ;; *) exit 14 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","resources":[{"name":"entry","uri":"test://entry"}],"ttlMs":1000,"cacheScope":"private"}}'
while IFS= read -r unexpected; do exit 15; done
"#;
        block_on(async {
            let cx = Cx::current().unwrap();
            for explicit in [true, false] {
                let (mut client, mut peer) =
                    crate::tests::make_scripted_apps_cancellation_client(script, cx.clone());
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap();
                host.bind_server_catalogs(catalog_binding(), true).unwrap();
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":"page","method":"resources/list","params":{}})
                        .to_string(),
                )
                .await
                .unwrap();
                let mut pending = Box::pin(host.process_next(&cx));
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                let mut accepted = [0];
                peer.read_exact(&mut accepted).unwrap();
                assert_eq!(accepted, *b"T");
                if explicit {
                    view.send_to_host(
                        &cx,
                        json!({
                            "jsonrpc":"2.0","method":"notifications/cancelled",
                            "params":{"requestId":"page"}
                        })
                        .to_string(),
                    )
                    .await
                    .unwrap();
                    pending.await.unwrap();
                } else {
                    drop(pending);
                    let mut idle = Box::pin(host.process_next(&cx));
                    poll_fn(|task| {
                        assert!(idle.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                }
                // No further View frame or core request has driven the writer.
                let control = serde_json::Deserializer::from_reader(&peer)
                    .into_iter::<Value>()
                    .next()
                    .unwrap()
                    .unwrap();
                assert_eq!(control["method"], "notifications/cancelled");
                assert_eq!(control["params"]["requestId"], 2);
                let id = McpAppsJsonRpcRequestId::string("page".into()).unwrap();
                let correlation = host
                    .admission
                    .clone()
                    .complete_error(McpAppsBridgeDirection::ViewToHost, &id);
                if explicit {
                    assert_eq!(correlation, Err(McpAppsBridgeError::UnknownCorrelation));
                } else {
                    assert_eq!(correlation, Ok(McpAppsRoutedMethod::ResourcesList));
                }
                let fresh = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "fresh",
                    "resources/list",
                    json!({}),
                )
                .await;
                assert_eq!(
                    fresh["result"],
                    catalog_page(McpAppsRoutedMethod::ResourcesList, None)
                );
                drop(host);
                client.close_with_cx(&cx).await.unwrap();
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn catalog_cursor_public_stdio_round_trip() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let script = r#"
IFS= read -r discovery || exit 91
case "$discovery" in *server/discover*io.modelcontextprotocol/ui*) ;; *) exit 92 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"resources":{},"prompts":{},"extensions":{"io.modelcontextprotocol/ui":{}}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"catalog-peer","version":"1"}}}}'
id=2
for method in resources/list resources/templates/list prompts/list; do
    case "$method" in
        resources/list) members='"resources":[{"name":"entry","uri":"test://entry"}]' ;;
        resources/templates/list) members='"resourceTemplates":[{"name":"entry","uriTemplate":"test://{entry}"}]' ;;
        prompts/list) members='"prompts":[{"name":"entry"}]' ;;
    esac
    for page in first second; do
        IFS= read -r request || exit 93
        case "$request" in *"\"method\":\"$method\""*) ;; *) exit 94 ;; esac
        case "$request" in *"\"id\":$id"*) ;; *) exit 95 ;; esac
        case "$request" in *io.modelcontextprotocol/protocolVersion*2026-07-28*) ;; *) exit 96 ;; esac
        case "$request" in *view-first*|*view-second*|*view-tampered*) exit 97 ;; esac
        if [ "$page" = first ]; then
            case "$request" in *'"cursor"'*) exit 98 ;; esac
            cursor=',"nextCursor":"upstream-cursor"'
        else
            case "$request" in *'"cursor":"upstream-cursor"'*) ;; *) exit 99 ;; esac
            cursor=''
        fi
        printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete",%s,"ttlMs":1000,"cacheScope":"private"%s}}\n' "$id" "$members" "$cursor"
        id=$((id + 1))
    done
done
IFS= read -r ping || exit 100
case "$ping" in *'"method":"server/discover"'*'"id":8'*|*'"id":8'*'"method":"server/discover"'*) ;; *) exit 101 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":8,"result":{}}'
exec sleep 10
"#;
            let mut client = crate::ClientBuilder::new()
                .protocol_plan(crate::ClientProtocolPlan::stdio(fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly))
                .mcp_apps(fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.into()]).unwrap())
                .connect_stdio_with_cx(&cx, "sh", &["-c", script]).await.unwrap();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap();
            public_catalog_pages(&cx, &mut host, &mut view).await;
            drop(host);
            client.ping_with_cx(&cx, &McpRequestCancellation::new()).await.unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn catalog_cursor_public_http_round_trip() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for index in 0..7 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0_u8; 4096];
                let header_end = loop {
                    let count = stream.read(&mut buffer).unwrap();
                    assert!(count > 0);
                    bytes.extend_from_slice(&buffer[..count]);
                    if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                        break end + 4;
                    }
                };
                let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                while bytes.len() < header_end + length {
                    let count = stream.read(&mut buffer).unwrap();
                    assert!(count > 0);
                    bytes.extend_from_slice(&buffer[..count]);
                }
                let request: Value =
                    serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
                assert_eq!(request["id"], index + 1);
                let result = if index == 0 {
                    assert_eq!(request["method"], "server/discover");
                    json!({"resultType":"complete","supportedVersions":["2026-07-28"],
                        "capabilities":{"resources":{},"prompts":{},"extensions":{"io.modelcontextprotocol/ui":{}}},
                        "ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"http-catalog-peer","version":"1"}}})
                } else {
                    let (method, name) = match (index - 1) / 2 {
                        0 => (McpAppsRoutedMethod::ResourcesList, "resources/list"),
                        1 => (
                            McpAppsRoutedMethod::ResourceTemplatesList,
                            "resources/templates/list",
                        ),
                        _ => (McpAppsRoutedMethod::PromptsList, "prompts/list"),
                    };
                    assert_eq!(request["method"], name);
                    assert_eq!(
                        request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                        "2026-07-28"
                    );
                    let first = index % 2 == 1;
                    if first {
                        assert!(request["params"].get("cursor").is_none());
                    } else {
                        assert_eq!(request["params"]["cursor"], "upstream-cursor");
                    }
                    assert!(!request.to_string().contains("view-"));
                    let mut page = catalog_page(method, first.then_some("upstream-cursor"));
                    page["resultType"] = json!("complete");
                    page
                };
                let body = json!({"jsonrpc":"2.0","id":index + 1,"result":result}).to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
                stream.flush().unwrap();
            }
        });
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let plan = crate::ClientProtocolPlan::http(
                fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
                Some(crate::CanonicalHttpUrl::parse(&format!("http://{address}/mcp")).unwrap()),
                None,
                None,
                "credential".into(),
                "security".into(),
                "transport".into(),
                1,
                1,
                0,
            )
            .unwrap();
            let mut client = crate::ClientBuilder::new()
                .protocol_plan(plan)
                .mcp_apps(
                    fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![
                        fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.into(),
                    ])
                    .unwrap(),
                )
                .connect_http_client_with_cx(&cx)
                .await
                .unwrap();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client
                .mcp_apps_wire_host(transport, wire_configuration())
                .unwrap();
            public_catalog_pages(&cx, &mut host, &mut view).await;
        });
        server.join().unwrap();
    }

    fn server_input_required(state: &str) -> Value {
        json!({
            "resultType": "input_required", "requestState": state,
            "inputRequests": {"sample": {"method": "sampling/createMessage", "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": "Review this View's input"}}],
                "maxTokens": 32
            }}}
        })
    }

    fn server_input_response() -> Value {
        json!({"sample": {
            "role": "assistant", "model": "host-approved-model",
            "content": {"type": "text", "text": "host-approved answer"},
            "stopReason": "endTurn"
        }})
    }

    fn server_input_complete() -> Value {
        json!({"resultType": "complete", "content": [{"type": "text", "text": "completed core operation"}]})
    }

    // Keep every content block individually admissible. One extra block is
    // enough to cross only the complete bridge frame's byte bound.
    fn large_apps_complete_result(method: McpAppsRoutedMethod, oversized: bool) -> Value {
        let marker = "private-completed-operation:";
        let text = format!(
            "{marker}{}",
            "x".repeat(fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES - marker.len())
        );
        let blocks = fastmcp_protocol::MAX_MCP_APPS_BRIDGE_MESSAGE_BYTES
            / fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES
            - usize::from(!oversized);
        match method {
            McpAppsRoutedMethod::ToolsCall => {
                json!({"content": vec![json!({"type": "text", "text": text}); blocks]})
            }
            McpAppsRoutedMethod::ResourcesRead => {
                json!({
                    "contents": vec![json!({"uri": "test://private", "text": text}); blocks],
                    "ttlMs": 0,
                    "cacheScope": "private"
                })
            }
            _ => panic!("large completion fixture requires a tool or resource"),
        }
    }

    fn assert_large_apps_frame_admission(
        method: McpAppsRoutedMethod,
        result: &Value,
        oversized: bool,
    ) {
        McpAppsJsonRpcEnvelope::validate_response_for(method, result).unwrap();
        let encoded = McpAppsJsonRpcEnvelope::Response {
            id: McpAppsJsonRpcRequestId::string("completed-operation".into()).unwrap(),
            result: result.clone(),
        }
        .encode(McpAppsBridgeDirection::HostToView);
        if oversized {
            assert!(matches!(encoded, Err(McpAppsBridgeError::MessageTooLarge)));
        } else {
            assert!(encoded.is_ok());
        }
    }

    fn apps_server_tool_page(names: &[&str]) -> Value {
        json!({
            "resultType": "complete",
            "tools": names.iter().map(|name| json!({
                "name": name, "inputSchema": {"type": "object"}
            })).collect::<Vec<_>>(),
            "ttlMs": 0, "cacheScope": "private"
        })
    }

    fn server_input_http_peer(
        results: Vec<Value>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<Value>>) {
        server_input_http_peer_with_extensions(results, false, false)
    }

    fn server_input_http_peer_with_extensions(
        results: Vec<Value>,
        tasks: bool,
        sse: bool,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<Value>>) {
        server_input_http_peer_with_catalog(results, tasks, sse, true)
    }

    // Existing composition tests inspect operation continuations separately
    // from catalog discovery. Their fixture supplies ordinary listed tools
    // and verifies each discovery request before returning that operation
    // trace. Visibility tests disable this and inspect every real request.
    fn server_input_http_peer_with_catalog(
        results: Vec<Value>,
        tasks: bool,
        sse: bool,
        automatic_catalog: bool,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<Value>>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let peer = std::thread::spawn(move || {
            let mut discovery = json!({
                "resultType":"complete", "supportedVersions":["2026-07-28"],
                "capabilities":{"tools":{},"resources":{},"extensions":{"io.modelcontextprotocol/ui":{}}},
                "ttlMs":0, "cacheScope":"private",
                "_meta":{"io.modelcontextprotocol/serverInfo":{"name":"apps-server-input-peer","version":"1"}}
            });
            if tasks {
                discovery["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"] =
                    json!({});
            }
            let mut requests = Vec::new();
            let mut next_id = 1;
            for scripted_result in std::iter::once(discovery).chain(results) {
                loop {
                    let accept_deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(5);
                    let (mut stream, _) = loop {
                        match listener.accept() {
                            Ok(connection) => break connection,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(
                                    std::time::Instant::now() < accept_deadline,
                                    "expected Apps core request was never sent"
                                );
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            Err(error) => panic!("Apps test peer could not accept: {error}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut bytes = Vec::new();
                    let mut buffer = [0_u8; 4096];
                    let header_end = loop {
                        let count = stream.read(&mut buffer).unwrap();
                        assert!(count > 0, "peer must receive a complete request");
                        bytes.extend_from_slice(&buffer[..count]);
                        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                            break end + 4;
                        }
                        assert!(bytes.len() < 64 * 1024);
                    };
                    let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    assert!(length < 2 * fastmcp_protocol::MAX_MCP_APPS_BRIDGE_MESSAGE_BYTES);
                    while bytes.len() < header_end + length {
                        let count = stream.read(&mut buffer).unwrap();
                        assert!(count > 0);
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    let request: Value =
                        serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
                    assert_eq!(
                        request["id"], next_id,
                        "every continuation needs a fresh core ID"
                    );
                    next_id += 1;
                    if requests.is_empty() {
                        assert_eq!(request["method"], "server/discover");
                    }
                    let catalog = automatic_catalog && request["method"] == "tools/list";
                    let result = if catalog {
                        let parameters = request["params"].as_object().unwrap();
                        assert!(parameters.keys().all(|key| key == "_meta"));
                        #[cfg(feature = "tasks")]
                        let tasks_ext_id =
                            fastmcp_protocol::extensions::OFFICIAL_TASKS_EXTENSION_ID;
                        #[cfg(not(feature = "tasks"))]
                        let tasks_ext_id = "io.modelcontextprotocol/tasks";
                        assert!(
                            request["params"]["_meta"][crate::FINAL_CLIENT_CAPABILITIES_META_KEY]
                                ["extensions"]
                                .get(tasks_ext_id)
                                .is_none()
                        );
                        apps_server_tool_page(&[
                            "server_task",
                            "ordinary",
                            "healthy",
                            "needs-task-input",
                            "sibling-task",
                            "server_echo",
                            "needs-input",
                            "sibling-input",
                            "sibling-healthy",
                        ])
                    } else {
                        scripted_result.clone()
                    };
                    let body =
                        json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string();
                    let is_task_method = request["method"]
                        .as_str()
                        .is_some_and(|method| method.starts_with("tasks/"));
                    let (body, content_type) = if sse && !requests.is_empty() && !is_task_method {
                        (
                            format!("event: message\ndata: {body}\n\n"),
                            "text/event-stream",
                        )
                    } else {
                        (body, "application/json")
                    };
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
                    stream.flush().unwrap();
                    if !catalog {
                        requests.push(request);
                        break;
                    }
                }
            }
            requests
        });
        (address, peer)
    }

    async fn server_input_http_client(cx: &Cx, address: std::net::SocketAddr) -> crate::HttpClient {
        server_input_http_client_with_timeout(cx, address, std::time::Duration::from_secs(5)).await
    }

    async fn server_input_http_client_with_timeout(
        cx: &Cx,
        address: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> crate::HttpClient {
        let plan = crate::ClientProtocolPlan::http(
            fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
            Some(crate::CanonicalHttpUrl::parse(&format!("http://{address}/mcp")).unwrap()),
            None,
            None,
            "credential".into(),
            "security".into(),
            "transport".into(),
            1,
            1,
            0,
        )
        .unwrap();
        crate::ClientBuilder::new()
            .protocol_plan(plan)
            .capabilities(fastmcp_protocol::ClientCapabilities {
                sampling: Some(fastmcp_protocol::SamplingCapability::default()),
                ..fastmcp_protocol::ClientCapabilities::default()
            })
            .mcp_apps(
                fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![
                    fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.into(),
                ])
                .unwrap(),
            )
            .request_timeout_policy(crate::RequestTimeoutPolicy::new(timeout, timeout).unwrap())
            .connect_http_client_with_cx(cx)
            .await
            .unwrap()
    }

    #[test]
    fn public_http_apps_cacheable_views_always_receive_fresh_core_results() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for sse in [false, true] {
                for (method, field, label) in [
                    ("resources/list", "resources", "name"),
                    ("resources/templates/list", "resourceTemplates", "name"),
                    ("prompts/list", "prompts", "name"),
                    ("resources/read", "contents", "text"),
                ] {
                    let params = if method == "resources/read" {
                        json!({"uri":"test://entry"})
                    } else {
                        json!({})
                    };
                    let result = |value: &str| {
                        let item = match method {
                            "resources/list" => json!({"name":value,"uri":"test://entry"}),
                            "resources/templates/list" => {
                                json!({"name":value,"uriTemplate":"test://{entry}"})
                            }
                            "prompts/list" => json!({"name":value}),
                            "resources/read" => json!({"uri":"test://entry","text":value}),
                            _ => unreachable!(),
                        };
                        let mut result = json!({"resultType":"complete","cacheScope":"private"});
                        result[field] = json!([item]);
                        if value != "missing" {
                            result["ttlMs"] = json!(60_000);
                        }
                        result
                    };
                    let results = ["native", "first", "second", "missing"].map(result);
                    let (address, peer) =
                        server_input_http_peer_with_catalog(results.into(), false, sse, false);
                    let mut client = server_input_http_client(&cx, address).await;
                    let native = client
                        .request_final_core(&cx, method, params.clone())
                        .await
                        .unwrap();
                    let stats = client.final_result_cache_stats();
                    assert_eq!(stats.fills, 1);
                    let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                    let mut host = client
                        .mcp_apps_wire_host(transport, wire_configuration())
                        .unwrap();
                    host.bind_server_catalogs(catalog_binding(), true).unwrap();
                    activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                    for (value, ttl) in [("first", 60_000), ("second", 60_000), ("missing", 0)] {
                        let response = stateful_wire_request(
                            &mut host,
                            &mut view,
                            &cx,
                            "same-view-id",
                            method,
                            params.clone(),
                        )
                        .await;
                        assert_eq!(response["result"][field][0][label], value);
                        assert_eq!(response["result"]["ttlMs"], ttl);
                    }
                    drop(host);
                    assert_eq!(client.final_result_cache_stats(), stats);
                    assert_eq!(
                        client.take_final_cache_ttl_diagnostics(),
                        vec![crate::FinalCacheTtlDiagnostic::Missing]
                    );
                    let requests = peer.join().unwrap();
                    assert_eq!(requests.len(), 5);
                    for request in &requests[1..] {
                        assert_eq!(request["method"], method);
                        assert_ne!(request["id"], "same-view-id");
                    }
                    let replay = client
                        .request_final_core(&cx, method, params)
                        .await
                        .unwrap();
                    crate::cache::assert_replay_preserves_everything_but_aged_ttl(
                        &native.encode().unwrap(),
                        &replay.encode().unwrap(),
                        method,
                    );
                    assert_eq!(client.final_result_cache_stats().hits, stats.hits + 1);
                }
            }
        });
    }

    #[test]
    fn public_http_apps_tool_visibility_controls_real_dispatch() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (metadata, allowed) in [
                (None, true),
                (Some(json!({})), true),
                (Some(json!({"visibility": ["app"]})), true),
                (Some(json!({"visibility": ["model", "app", "app"]})), true),
                (Some(json!({"visibility": ["model"]})), false),
                (Some(json!({"visibility": []})), false),
                (Some(json!({"visibility": null})), false),
                (Some(json!({"visibility": ["App"]})), false),
                (
                    Some(json!({"visibility": ["app"], "permissions": {}})),
                    false,
                ),
            ] {
                let mut page = apps_server_tool_page(&["selected"]);
                if let Some(metadata) = metadata {
                    page["tools"][0]["_meta"] = json!({"ui": metadata});
                }
                let mut results = vec![page];
                if allowed {
                    results.push(server_input_complete());
                }
                let (address, peer) =
                    server_input_http_peer_with_catalog(results, false, false, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap();
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "view-private-id",
                    "tools/call",
                    json!({"name": "selected", "arguments": {"value": 7}}),
                )
                .await;
                assert_eq!(response.get("result").is_some(), allowed);
                assert_eq!(response.get("error").is_some(), !allowed);
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), if allowed { 3 } else { 2 });
                assert_eq!(requests[1]["method"], "tools/list");
                assert!(requests[1]["params"].get("name").is_none());
                assert!(requests[1]["params"].get("arguments").is_none());
                assert!(requests[1]["params"].get("inputResponses").is_none());
                assert!(
                    requests
                        .iter()
                        .all(|request| !request.to_string().contains("view-private-id"))
                );
                if allowed {
                    assert_eq!(requests[2]["method"], "tools/call");
                    assert_eq!(requests[2]["params"]["name"], "selected");
                    assert_eq!(requests[2]["params"]["arguments"], json!({"value": 7}));
                }
            }
        });
    }

    #[test]
    fn public_http_apps_tool_visibility_reads_all_pages_and_never_reuses_a_grant() {
        let mut first = apps_server_tool_page(&["unrelated"]);
        first["nextCursor"] = json!("private-catalog-cursor");
        first["ttlMs"] = json!(60_000);
        let mut visible = apps_server_tool_page(&["selected"]);
        visible["tools"][0]["_meta"] = json!({"ui": {"visibility": ["app"]}});
        visible["ttlMs"] = json!(60_000);
        let mut revoked = visible.clone();
        revoked["tools"][0]["_meta"]["ui"]["visibility"] = json!(["model"]);
        let (address, peer) = server_input_http_peer_with_catalog(
            vec![first, visible, server_input_complete(), revoked],
            false,
            false,
            false,
        );
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client
                .mcp_apps_wire_host(transport, wire_configuration())
                .unwrap();
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            for allowed in [true, false] {
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "same-view-id",
                    "tools/call",
                    json!({"name": "selected"}),
                )
                .await;
                assert_eq!(response.get("result").is_some(), allowed);
                assert!(!response.to_string().contains("private-catalog-cursor"));
            }
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
        });
        let requests = peer.join().unwrap();
        assert_eq!(
            requests
                .iter()
                .map(|request| request["method"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "server/discover",
                "tools/list",
                "tools/list",
                "tools/call",
                "tools/list"
            ]
        );
        assert_eq!(requests[2]["params"]["cursor"], "private-catalog-cursor");
        assert!(
            requests[4]["params"].get("cursor").is_none(),
            "new calls restart catalog admission"
        );
    }

    #[test]
    fn public_http_apps_tool_visibility_preserves_empty_repeated_and_cyclic_cursors() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for sse in [false, true] {
                let cursors = [
                    Some(""),
                    Some(" \topaque/雪?x=%2f "),
                    Some(" \topaque/雪?x=%2f "),
                    Some("cycle"),
                    Some(" \topaque/雪?x=%2f "),
                    Some(""),
                    None,
                ];
                let mut results = Vec::new();
                for (index, cursor) in cursors.iter().enumerate() {
                    let mut page = if index == 0 {
                        apps_server_tool_page(&["selected"])
                    } else {
                        apps_server_tool_page(&[])
                    };
                    if let Some(cursor) = cursor {
                        page["nextCursor"] = json!(cursor);
                    }
                    results.push(page);
                }
                results.push(server_input_complete());
                let (address, peer) =
                    server_input_http_peer_with_catalog(results, false, sse, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap();
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "opaque-cursor-view",
                    "tools/call",
                    json!({"name": "selected", "arguments": {"value": 7}}),
                )
                .await;
                assert_eq!(
                    response["result"],
                    json!({"content": [{"type": "text", "text": "completed core operation"}]})
                );
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                assert!(!response.to_string().contains("opaque/"));
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), cursors.len() + 2);
                for (index, request) in requests[1..=cursors.len()].iter().enumerate() {
                    assert_eq!(request["method"], "tools/list");
                    assert_eq!(
                        request["params"].get("cursor").and_then(Value::as_str),
                        index.checked_sub(1).and_then(|previous| cursors[previous]),
                    );
                    assert_eq!(request["params"]["_meta"], requests[1]["params"]["_meta"]);
                    assert!(request["params"].get("name").is_none());
                    assert!(request["params"].get("arguments").is_none());
                }
                let call = requests.last().unwrap();
                assert_eq!(call["method"], "tools/call");
                assert_eq!(call["params"]["name"], "selected");
                assert_eq!(call["params"]["arguments"], json!({"value": 7}));
                assert!(call["params"].get("cursor").is_none());
            }
        });
    }

    #[test]
    fn public_http_apps_tool_visibility_rejects_missing_ambiguous_and_unbounded_catalogs() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (case, allowed) in [
                ("missing", false),
                ("duplicate", false),
                ("later-duplicate", false),
                ("unrelated-invalid", false),
                ("cursor-cycle", false),
                ("page-floor", true),
                ("pages", false),
                ("tool-floor", true),
                ("tools", false),
                ("byte-floor", true),
                ("bytes", false),
            ] {
                let mut page = apps_server_tool_page(&["selected"]);
                let mut results = match case {
                    "missing" => vec![apps_server_tool_page(&[])],
                    "duplicate" => vec![apps_server_tool_page(&["selected", "selected"])],
                    "later-duplicate" => {
                        page["nextCursor"] = json!("second");
                        vec![page, apps_server_tool_page(&["selected"])]
                    }
                    "unrelated-invalid" => {
                        let mut page = apps_server_tool_page(&["selected", "other"]);
                        page["tools"][1]["_meta"] = json!({"ui": {"visibility": ["unknown"]}});
                        vec![page]
                    }
                    "cursor-cycle" => (0..MAX_APPS_CATALOG_PAGES)
                        .map(|index| {
                            let mut page = if index == 0 {
                                apps_server_tool_page(&["selected"])
                            } else {
                                apps_server_tool_page(&[])
                            };
                            page["nextCursor"] = json!(if index % 2 == 0 { "one" } else { "two" });
                            page
                        })
                        .collect(),
                    "page-floor" | "pages" => (0..MAX_APPS_CATALOG_PAGES)
                        .map(|index| {
                            let mut page = if index == 0 {
                                apps_server_tool_page(&["selected"])
                            } else {
                                apps_server_tool_page(&[])
                            };
                            if index + 1 < MAX_APPS_CATALOG_PAGES || !allowed {
                                // The pair differs only in whether the final
                                // page terminates. Repetition grants no extra
                                // page and must not prematurely refuse one.
                                page["nextCursor"] = json!("");
                            }
                            page
                        })
                        .collect(),
                    "tool-floor" | "tools" => {
                        page["tools"] = json!(
                            (0..MAX_MCP_APPS_VIEW_TOOLS)
                                .map(|index| {
                                    let name = if index == 0 {
                                        "selected".to_owned()
                                    } else {
                                        format!("tool-{index}")
                                    };
                                    json!({"name": name, "inputSchema": {"type": "object"}})
                                })
                                .collect::<Vec<_>>()
                        );
                        // Cross-page overflow must be refused even though
                        // both pages satisfy the protocol's per-array bound.
                        if allowed {
                            vec![page]
                        } else {
                            page["nextCursor"] = json!("one-too-many");
                            vec![page, apps_server_tool_page(&["extra"])]
                        }
                    }
                    "byte-floor" | "bytes" => {
                        // Both fixtures contain a callable selected tool and
                        // two individually bounded pages. The single-byte
                        // difference crosses the cumulative result budget,
                        // including its inert open siblings.
                        page["nextCursor"] = json!("last");
                        page["catalogPadding"] = json!("");
                        let mut last = apps_server_tool_page(&[]);
                        last["catalogPadding"] = json!("");
                        let base = page.to_string().len() + last.to_string().len();
                        let padding =
                            MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES - base + usize::from(!allowed);
                        page["catalogPadding"] = json!("x".repeat(padding / 2));
                        last["catalogPadding"] = json!("x".repeat(padding - padding / 2));
                        vec![page, last]
                    }
                    _ => unreachable!(),
                };
                if allowed {
                    results.push(server_input_complete());
                }
                let expected = results.len() + 1;
                let (address, peer) =
                    server_input_http_peer_with_catalog(results, false, false, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap();
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "catalog-denied",
                    "tools/call",
                    json!({"name": "selected"}),
                )
                .await;
                assert_eq!(response.get("error").is_some(), !allowed, "{case}");
                assert_eq!(response.get("result").is_some(), allowed, "{case}");
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), expected, "{case}");
                let catalog_end = requests.len() - usize::from(allowed);
                assert!(
                    requests[1..catalog_end]
                        .iter()
                        .all(|request| request["method"] == "tools/list"),
                    "{case}"
                );
                if allowed {
                    assert_eq!(requests.last().unwrap()["method"], "tools/call", "{case}");
                }
            }
        });
    }

    #[derive(Clone, Copy)]
    enum ServerInputDecision {
        Respond,
        Refuse,
        Pending,
        CancelBeforeReturn,
    }

    struct ServerInputDrop(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for ServerInputDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct ServerInputEffects {
        decision: ServerInputDecision,
        responses: fastmcp_protocol::FinalInputResponses,
        calls: Arc<Mutex<Vec<Value>>>,
        cancellation: Arc<Mutex<Option<McpRequestCancellation>>>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl ServerInputEffects {
        fn new(response: Value, decision: ServerInputDecision) -> Self {
            Self {
                decision,
                responses: serde_json::from_value(response).unwrap(),
                calls: Arc::new(Mutex::new(Vec::new())),
                cancellation: Arc::new(Mutex::new(None)),
                dropped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }
    }

    impl McpAppsWireHostEffects for ServerInputEffects {
        async fn resolve_server_input(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            params: &Value,
            input_required: &fastmcp_protocol::InputRequiredResult,
        ) -> Result<fastmcp_protocol::FinalInputResponses, McpAppsHostError> {
            wire_policy_checkpoint(cx, cancellation)?;
            assert!(matches!(
                method,
                McpAppsRoutedMethod::ToolsCall | McpAppsRoutedMethod::ResourcesRead
            ));
            self.calls.lock().unwrap().push(json!({
                "params": params, "state": input_required.request_state()
            }));
            *self.cancellation.lock().unwrap() = Some(cancellation.clone());
            let _drop = ServerInputDrop(Arc::clone(&self.dropped));
            match self.decision {
                ServerInputDecision::Respond => {}
                ServerInputDecision::Refuse => return Err(wire_policy_denied()),
                ServerInputDecision::Pending => std::future::pending::<()>().await,
                ServerInputDecision::CancelBeforeReturn => {
                    cancellation.cancel();
                }
            }
            Ok(if input_required.input_requests().is_some() {
                self.responses.clone()
            } else {
                fastmcp_protocol::FinalInputResponses::default()
            })
        }
    }

    #[cfg(feature = "tasks")]
    fn server_task_snapshot(status: &str, creation: bool) -> Value {
        let mut task = json!({
            "resultType": if creation { "task" } else { "complete" },
            "taskId": "private-server-task", "status": status,
            "createdAt": "2026-07-28T12:00:00.000Z",
            "lastUpdatedAt": "2026-07-28T12:00:01.000Z",
            "ttlMs": null, "pollIntervalMs": 1,
            "statusMessage": "Host-private status"
        });
        match status {
            "input_required" => {
                task["inputRequests"] = server_input_required("unused")["inputRequests"].clone();
            }
            "completed" => {
                let mut result = server_input_complete();
                result.as_object_mut().unwrap().remove("resultType");
                task["result"] = result;
            }
            "failed" => task["error"] = json!({"code":-32603,"message":"Host-private failure"}),
            _ => {}
        }
        task
    }

    #[cfg(feature = "tasks")]
    struct ServerTaskEffects {
        policy: Option<McpAppsServerTaskPolicy>,
        approve: bool,
        revoke_after: Option<usize>,
        snapshots: Arc<Mutex<Vec<Value>>>,
        input: ServerInputEffects,
        cancellation_allowed: bool,
        cancellation_error: bool,
        revoke_cancellation: bool,
        cancellation_reviews: Arc<Mutex<Vec<Value>>>,
    }

    #[cfg(feature = "tasks")]
    impl ServerTaskEffects {
        fn new() -> Self {
            Self {
                policy: Some(
                    McpAppsServerTaskPolicy::new(
                        std::time::Duration::from_millis(10),
                        16,
                        64 * 1024,
                    )
                    .unwrap(),
                ),
                approve: true,
                revoke_after: None,
                snapshots: Arc::new(Mutex::new(Vec::new())),
                input: ServerInputEffects::new(
                    server_input_response(),
                    ServerInputDecision::Respond,
                ),
                cancellation_allowed: false,
                cancellation_error: false,
                revoke_cancellation: false,
                cancellation_reviews: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[cfg(feature = "tasks")]
    #[allow(
        clippy::unused_async_trait_impl,
        reason = "test Host decisions use the public async effect hooks"
    )]
    impl McpAppsWireHostEffects for ServerTaskEffects {
        async fn server_task_policy(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: &Value,
        ) -> Result<Option<McpAppsServerTaskPolicy>, McpAppsHostError> {
            wire_policy_checkpoint(cx, cancellation)?;
            assert!(params.get("name").is_some());
            Ok(self.policy)
        }

        async fn approve_server_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: &Value,
            task: &crate::FinalTask,
        ) -> Result<(), McpAppsHostError> {
            wire_policy_checkpoint(cx, cancellation)?;
            let mut snapshots = self.snapshots.lock().unwrap();
            snapshots.push(
                json!({"params":params,"taskId":task.base().task_id,"status":task.base().status}),
            );
            if !self.approve
                || self
                    .revoke_after
                    .is_some_and(|limit| snapshots.len() > limit)
            {
                return Err(wire_policy_denied());
            }
            Ok(())
        }

        async fn resolve_server_input(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            params: &Value,
            input_required: &fastmcp_protocol::InputRequiredResult,
        ) -> Result<fastmcp_protocol::FinalInputResponses, McpAppsHostError> {
            self.input
                .resolve_server_input(cx, cancellation, method, params, input_required)
                .await
        }

        fn cancelled(
            &mut self,
            _cx: &Cx,
            _request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            if self.revoke_cancellation {
                self.cancellation_allowed = false;
            }
            Ok(())
        }

        fn approve_server_task_cancellation(
            &mut self,
            cx: &Cx,
            params: &Value,
            task: &crate::FinalTask,
        ) -> Result<bool, McpAppsHostError> {
            assert!(cx.checkpoint().is_ok());
            self.cancellation_reviews.lock().unwrap().push(json!({
                "params": params, "taskId": task.base().task_id, "status": task.base().status
            }));
            if self.cancellation_error {
                Err(wire_policy_denied())
            } else {
                Ok(self.cancellation_allowed)
            }
        }
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_server_task_composes_mrtr_input_and_completion_without_replay() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for sse in [false, true] {
                let (address, peer) = server_input_http_peer_with_extensions(vec![
                    server_input_required("pre-task-state"),
                    server_task_snapshot("working", true),
                    server_task_snapshot("input_required", false),
                    json!({"resultType":"complete"}),
                    server_task_snapshot("input_required", false),
                    server_task_snapshot("completed", false),
                ], true, sse);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let effects = ServerTaskEffects::new();
                let calls = Arc::clone(&effects.input.calls);
                let snapshots = Arc::clone(&effects.snapshots);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let params = json!({"name":"server_task","arguments":{"value":7}});
                let result = stateful_wire_request(&mut host, &mut view, &cx, "view-task-id", "tools/call", params.clone()).await;
                assert_eq!(result["result"], json!({"content":[{"type":"text","text":"completed core operation"}]}));
                assert!(!result.to_string().contains("private-server-task"));
                assert!(!result.to_string().contains("Host-private"));
                assert_eq!(*calls.lock().unwrap(), vec![
                    json!({"params":params,"state":"pre-task-state"}),
                    json!({"params":params,"state":null}),
                ]);
                assert!(snapshots.lock().unwrap().iter().all(|snapshot| snapshot["params"] == params));
                assert_eq!(stateful_wire_request(&mut host, &mut view, &cx, "alive", "ping", json!({})).await["result"], json!({}));
                let requests = peer.join().unwrap();
                assert_eq!(requests.iter().map(|request| request["method"].as_str().unwrap()).collect::<Vec<_>>(), vec![
                    "server/discover", "tools/call", "tools/call", "tasks/get", "tasks/update", "tasks/get", "tasks/get",
                ]);
                assert_eq!(requests[1]["params"]["_meta"][crate::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"][fastmcp_protocol::TASKS_EXTENSION], json!({}));
                assert_eq!(requests[2]["params"]["requestState"], "pre-task-state");
                for request in &requests[3..] {
                    assert_eq!(request["params"]["taskId"], "private-server-task");
                    assert!(request["params"].get("requestState").is_none());
                    assert!(!request.to_string().contains("view-task-id"));
                }
                assert_eq!(requests[4]["params"]["inputResponses"], server_input_response());
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_task_completion_obeys_the_complete_frame_budget() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for oversized in [false, true] {
                let result = large_apps_complete_result(McpAppsRoutedMethod::ToolsCall, oversized);
                assert_large_apps_frame_admission(
                    McpAppsRoutedMethod::ToolsCall,
                    &result,
                    oversized,
                );
                let mut completed = server_task_snapshot("completed", false);
                completed["result"] = result.clone();
                let (address, peer) = server_input_http_peer_with_extensions(
                    vec![
                        server_task_snapshot("working", true),
                        server_task_snapshot("input_required", false),
                        json!({"resultType": "complete"}),
                        completed,
                    ],
                    true,
                    false,
                );
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let mut effects = ServerTaskEffects::new();
                // Permit the complete snapshot so this exercises publication
                // after actual Task completion, not the observation quota.
                effects.policy = Some(
                    McpAppsServerTaskPolicy::new(
                        std::time::Duration::from_millis(10),
                        16,
                        4 * 1024 * 1024,
                    )
                    .unwrap(),
                );
                let calls = Arc::clone(&effects.input.calls);
                let snapshots = Arc::clone(&effects.snapshots);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "completed-operation",
                    "tools/call",
                    json!({"name": "server_task"}),
                )
                .await;
                if oversized {
                    assert_eq!(
                        response,
                        json!({
                            "jsonrpc": "2.0", "id": "completed-operation",
                            "error": {"code": -32000, "message": "MCP Apps request rejected"}
                        })
                    );
                } else {
                    assert_eq!(response["result"], result);
                }
                assert!(!response.to_string().contains("private-server-task"));
                assert_eq!(calls.lock().unwrap().len(), 1);
                assert_eq!(
                    snapshots.lock().unwrap().last().unwrap()["status"],
                    "completed"
                );
                assert_eq!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "completed-operation",
                        "ping",
                        json!({}),
                    )
                    .await["result"],
                    json!({})
                );
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                let requests = peer.join().unwrap();
                assert_eq!(
                    requests
                        .iter()
                        .map(|request| request["method"].as_str().unwrap())
                        .collect::<Vec<_>>(),
                    vec![
                        "server/discover",
                        "tools/call",
                        "tasks/get",
                        "tasks/update",
                        "tasks/get"
                    ]
                );
                assert_eq!(
                    requests[3]["params"]["inputResponses"],
                    server_input_response()
                );
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_server_task_requires_creation_and_snapshot_consent() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for opted_in in [false, true] {
                let (address, peer) = server_input_http_peer_with_extensions(vec![server_task_snapshot("working", true), server_input_complete()], true, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let mut effects = ServerTaskEffects::new();
                if !opted_in { effects.policy = None; }
                effects.approve = false;
                let snapshots = Arc::clone(&effects.snapshots);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                assert!(stateful_wire_request(&mut host, &mut view, &cx, "refused", "tools/call", json!({"name":"server_task"})).await.get("error").is_some());
                assert_eq!(snapshots.lock().unwrap().len(), usize::from(opted_in));
                assert!(stateful_wire_request(&mut host, &mut view, &cx, "healthy", "tools/call", json!({"name":"healthy"})).await.get("result").is_some());
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), 3, "refusal must not poll, update or cancel the Task");
                assert_eq!(requests[2]["method"], "tools/call");
                assert_eq!(requests[2]["params"]["name"], "healthy");
                assert_eq!(requests[1]["params"]["_meta"][crate::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"].get(fastmcp_protocol::TASKS_EXTENSION).is_some(), opted_in);
            }
            // A plain Host grants no creation consent either; it must strip
            // Tasks before the peer can create work, not just refuse a handle.
            let (address, peer) = server_input_http_peer_with_extensions(vec![server_input_complete()], true, false);
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap();
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            assert!(stateful_wire_request(&mut host, &mut view, &cx, "plain", "tools/call", json!({"name":"ordinary"})).await.get("result").is_some());
            let requests = peer.join().unwrap();
            assert!(requests[1]["params"]["_meta"][crate::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"].get(fastmcp_protocol::TASKS_EXTENSION).is_none());

            // The outer effects owner controls creation even if an inner
            // wrapper would have granted it.
            let (address, peer) = server_input_http_peer_with_extensions(vec![server_input_complete()], true, false);
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(ServerTaskEffects::new()).with_effects(());
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            assert!(stateful_wire_request(&mut host, &mut view, &cx, "ordinary", "tools/call", json!({"name":"server_task"})).await.get("result").is_some());
            let requests = peer.join().unwrap();
            assert!(requests[1]["params"]["_meta"][crate::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"].get(fastmcp_protocol::TASKS_EXTENSION).is_none());
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_server_task_rejects_identity_input_and_observation_budget_violations() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for case in [
                "identity",
                "creation-time",
                "polls",
                "bytes",
                "interval",
                "capability",
                "response-keys",
                "response-kind",
                "revoked-read",
                "revoked-update",
                "input-reuse",
            ] {
                let mut effects = ServerTaskEffects::new();
                let mut results = match case {
                    "identity" | "creation-time" => {
                        let mut terminal = server_task_snapshot("completed", false);
                        if case == "identity" {
                            terminal["taskId"] = json!("foreign-task");
                        } else {
                            terminal["createdAt"] = json!("2026-07-28T11:00:00.000Z");
                        }
                        vec![server_task_snapshot("working", true), terminal]
                    }
                    "polls" => {
                        effects.policy = Some(
                            McpAppsServerTaskPolicy::new(
                                std::time::Duration::from_millis(10),
                                1,
                                64 * 1024,
                            )
                            .unwrap(),
                        );
                        vec![
                            server_task_snapshot("working", true),
                            server_task_snapshot("working", false),
                        ]
                    }
                    "bytes" => {
                        effects.policy = Some(
                            McpAppsServerTaskPolicy::new(
                                std::time::Duration::from_millis(10),
                                16,
                                1,
                            )
                            .unwrap(),
                        );
                        vec![server_task_snapshot("working", true)]
                    }
                    "interval" => {
                        let mut task = server_task_snapshot("working", true);
                        task["pollIntervalMs"] = json!(u64::MAX);
                        vec![task]
                    }
                    "capability" => {
                        let mut task = server_task_snapshot("input_required", true);
                        task["inputRequests"]["unadvertised"] = json!({"method":"roots/list"});
                        vec![task]
                    }
                    "response-keys" | "response-kind" => {
                        effects.input.responses =
                            serde_json::from_value(if case == "response-keys" {
                                json!({"foreign":server_input_response()["sample"]})
                            } else {
                                json!({"sample":{"roots":[]}})
                            })
                            .unwrap();
                        vec![server_task_snapshot("input_required", true)]
                    }
                    "revoked-read" | "revoked-update" => {
                        effects.revoke_after = Some(1);
                        vec![server_task_snapshot(
                            if case == "revoked-read" {
                                "working"
                            } else {
                                "input_required"
                            },
                            true,
                        )]
                    }
                    "input-reuse" => {
                        let mut reused = server_task_snapshot("input_required", false);
                        reused["inputRequests"]["sample"]["params"]["maxTokens"] = json!(64);
                        vec![
                            server_task_snapshot("input_required", true),
                            json!({"resultType":"complete"}),
                            reused,
                        ]
                    }
                    _ => unreachable!(),
                };
                let expected_requests = results.len() + 2;
                results.push(server_input_complete());
                let (address, peer) = server_input_http_peer_with_extensions(results, true, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let calls = Arc::clone(&effects.input.calls);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let denied = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "denied",
                    "tools/call",
                    json!({"name":"server_task"}),
                )
                .await;
                assert!(denied.get("error").is_some(), "case {case}: {denied}");
                assert!(!denied.to_string().contains("private-server-task"));
                assert!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "healthy",
                        "tools/call",
                        json!({"name":"healthy"})
                    )
                    .await
                    .get("result")
                    .is_some(),
                    "case {case}"
                );
                if case == "capability" {
                    assert!(calls.lock().unwrap().is_empty());
                }
                if case == "input-reuse" {
                    assert_eq!(calls.lock().unwrap().len(), 1);
                }
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), expected_requests, "case {case}");
                assert_eq!(
                    requests.last().unwrap()["method"],
                    "tools/call",
                    "case {case}"
                );
                assert_eq!(
                    requests.last().unwrap()["params"]["name"],
                    "healthy",
                    "case {case}"
                );
                assert!(
                    !requests
                        .iter()
                        .any(|request| request["method"] == "tasks/cancel")
                );
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_server_task_cancellation_stays_with_its_view_and_drops_input() {
        let (address, peer) = server_input_http_peer_with_extensions(
            vec![
                server_task_snapshot("input_required", true),
                server_input_complete(),
            ],
            true,
            false,
        );
        let (sibling_address, sibling_peer) = server_input_http_peer_with_extensions(
            vec![server_task_snapshot("completed", true)],
            true,
            false,
        );
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let mut effects = ServerTaskEffects::new();
            effects.input.decision = ServerInputDecision::Pending;
            let calls = Arc::clone(&effects.input.calls);
            let dropped = Arc::clone(&effects.input.dropped);
            let cancellation = Arc::clone(&effects.input.cancellation);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":"same-view-id","method":"tools/call","params":{"name":"needs-task-input"}}).to_string()).await.unwrap();
            let mut pending = Box::pin(host.process_next(&cx));
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                if calls.lock().unwrap().is_empty() { Poll::Pending } else { Poll::Ready(()) }
            }).await;
            let mut sibling_client = server_input_http_client(&cx, sibling_address).await;
            let (sibling_transport, mut sibling_view) = mcp_apps_in_memory_wire_pair(8);
            let mut sibling_host = sibling_client.mcp_apps_wire_host(sibling_transport, wire_configuration()).unwrap().with_effects(ServerTaskEffects::new());
            activate_stateful_wire_host(&mut sibling_host, &mut sibling_view, &cx, None).await;
            assert!(stateful_wire_request(&mut sibling_host, &mut sibling_view, &cx, "same-view-id", "tools/call", json!({"name":"sibling-task"})).await.get("result").is_some());
            assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"same-view-id"}}).to_string()).await.unwrap();
            pending.await.unwrap();
            assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
            assert!(cancellation.lock().unwrap().as_ref().unwrap().is_cancel_requested());
            assert!(stateful_wire_request(&mut host, &mut view, &cx, "same-view-id", "tools/call", json!({"name":"healthy"})).await.get("result").is_some());
            assert_eq!(calls.lock().unwrap().len(), 1);
        });
        let requests = peer.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2]["method"], "tools/call");
        assert_eq!(requests[2]["params"]["name"], "healthy");
        assert_eq!(sibling_peer.join().unwrap().len(), 2);
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_remote_task_cancellation_requires_current_outer_host_grant() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for decision in ["allow", "deny", "error", "revoke", "abandon"] {
                let mut results = vec![server_task_snapshot("input_required", true)];
                if decision == "allow" {
                    results.push(json!({"resultType": "complete"}));
                }
                results.push(server_input_complete());
                let (address, peer) =
                    server_input_http_peer_with_extensions(results, true, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let mut inner = ServerTaskEffects::new();
                inner.cancellation_allowed = true;
                let inner_reviews = Arc::clone(&inner.cancellation_reviews);
                let mut effects = ServerTaskEffects::new();
                effects.input.decision = ServerInputDecision::Pending;
                effects.cancellation_allowed = decision != "deny";
                effects.cancellation_error = decision == "error";
                effects.revoke_cancellation = decision == "revoke";
                let reviews = Arc::clone(&effects.cancellation_reviews);
                let calls = Arc::clone(&effects.input.calls);
                let dropped = Arc::clone(&effects.input.dropped);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(inner)
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let params = json!({"name": "needs-task-input", "arguments": {"value": 7}});
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc": "2.0", "id": "private-view-cancel", "method": "tools/call", "params": params}).to_string(),
                )
                .await
                .unwrap();
                let mut pending = Box::pin(host.process_next(&cx));
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    if calls.lock().unwrap().is_empty() {
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "private-view-cancel"}}).to_string(),
                )
                .await
                .unwrap();
                if decision == "abandon" {
                    // Dropping an arbitrary drive does not preserve remote
                    // cancellation authority for a later control frame.
                    drop(pending);
                    host.process_next(&cx).await.unwrap();
                } else {
                    pending.await.unwrap();
                }
                assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
                if decision == "abandon" {
                    assert!(reviews.lock().unwrap().is_empty());
                } else {
                    assert_eq!(reviews.lock().unwrap().as_slice(), &[json!({
                        "params": params, "taskId": "private-server-task", "status": "input_required"
                    })]);
                }
                assert!(inner_reviews.lock().unwrap().is_empty());
                let successor = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "private-view-cancel",
                    "tools/call",
                    json!({"name": "healthy"}),
                )
                .await;
                assert!(successor.get("result").is_some(), "{decision}");
                let requests = peer.join().unwrap();
                let cancellations: Vec<_> = requests
                    .iter()
                    .filter(|request| request["method"] == "tasks/cancel")
                    .collect();
                assert_eq!(cancellations.len(), usize::from(decision == "allow"));
                if let Some(request) = cancellations.first() {
                    assert_eq!(request["params"]["taskId"], "private-server-task");
                    assert_eq!(request["id"], 4);
                }
                assert!(requests.iter().all(|request| {
                    request["method"] != "tasks/update"
                        && !request.to_string().contains("private-view-cancel")
                }));
                assert_eq!(requests.last().unwrap()["params"]["name"], "healthy");
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_cancellation_observer_error_denies_task_mutation_and_retires_view() {
        struct CancellationObserver {
            fail: bool,
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl McpAppsWireHostEffects for CancellationObserver {
            fn cancelled(
                &mut self,
                _cx: &Cx,
                _request_id: &McpAppsJsonRpcRequestId,
                _params: &McpAppsCancelledControlParams,
            ) -> Result<(), McpAppsHostError> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.fail {
                    Err(McpError::invalid_request("cancellation observer failed").into())
                } else {
                    Ok(())
                }
            }
        }

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for fail in [false, true] {
                let mut results = vec![server_task_snapshot("input_required", true)];
                if !fail {
                    results.push(json!({"resultType": "complete"}));
                }
                results.push(server_input_complete());
                let (address, peer) = server_input_http_peer_with_extensions(results, true, false);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let observer_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut effects = ServerTaskEffects::new();
                effects.input.decision = ServerInputDecision::Pending;
                effects.cancellation_allowed = true;
                let input_calls = Arc::clone(&effects.input.calls);
                let dropped = Arc::clone(&effects.input.dropped);
                let reviews = Arc::clone(&effects.cancellation_reviews);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(CancellationObserver {
                        fail,
                        calls: Arc::clone(&observer_calls),
                    })
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({
                        "jsonrpc": "2.0", "id": "view-call", "method": "tools/call",
                        "params": {"name": "needs-task-input"}
                    })
                    .to_string(),
                )
                .await
                .unwrap();
                let mut pending = Box::pin(host.process_next(&cx));
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    if input_calls.lock().unwrap().is_empty() {
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
                let cancelled = json!({
                    "jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": "view-call"}
                })
                .to_string();
                view.send_to_host(&cx, cancelled.clone()).await.unwrap();
                let result = pending.await;
                if fail {
                    assert!(matches!(
                        result,
                        Err(McpAppsHostError::Core(error))
                            if error.message == "cancellation observer failed"
                    ));
                } else {
                    result.unwrap();
                }
                assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
                assert_eq!(reviews.lock().unwrap().len(), usize::from(!fail));
                view.send_to_host(&cx, cancelled).await.unwrap();
                assert!(matches!(
                    host.process_next(&cx).await,
                    Err(McpAppsHostError::Bridge(
                        McpAppsBridgeError::UnknownCorrelation
                    ))
                ));
                assert_eq!(observer_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "view-call",
                        "tools/call",
                        json!({"name": "healthy"})
                    )
                    .await
                    .get("result")
                    .is_some()
                );
                let requests = peer.join().unwrap();
                let cancellations: Vec<_> = requests
                    .iter()
                    .filter(|request| request["method"] == "tasks/cancel")
                    .collect();
                assert_eq!(cancellations.len(), usize::from(!fail));
                if let Some(request) = cancellations.first() {
                    assert_eq!(request["params"]["taskId"], "private-server-task");
                }
                assert!(
                    requests
                        .iter()
                        .all(|request| request["method"] != "tasks/update")
                );
                assert_eq!(requests.last().unwrap()["params"]["name"], "healthy");
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn public_http_apps_server_task_keeps_original_deadline_during_wait_and_input() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for status in ["working", "input_required"] {
                let mut task = server_task_snapshot(status, true);
                task["pollIntervalMs"] = json!(2_000);
                let (address, peer) = server_input_http_peer_with_extensions(
                    vec![task, server_input_complete()],
                    true,
                    false,
                );
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client_with_timeout(
                    &cx,
                    address,
                    std::time::Duration::from_millis(150),
                )
                .await;
                let mut effects = ServerTaskEffects::new();
                effects.input.decision = ServerInputDecision::Pending;
                let dropped = Arc::clone(&effects.input.dropped);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                assert!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "expired",
                        "tools/call",
                        json!({"name":"server_task"})
                    )
                    .await
                    .get("error")
                    .is_some()
                );
                if status == "input_required" {
                    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
                }
                assert!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "healthy",
                        "tools/call",
                        json!({"name":"healthy"})
                    )
                    .await
                    .get("result")
                    .is_some()
                );
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), 3);
                assert_eq!(requests[2]["method"], "tools/call");
                assert_eq!(requests[2]["params"]["name"], "healthy");
            }
        });
    }

    #[test]
    fn public_http_apps_core_completion_obeys_the_complete_frame_budget() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (method, wire_method, params) in [
                (
                    McpAppsRoutedMethod::ToolsCall,
                    "tools/call",
                    json!({"name": "server_echo"}),
                ),
                (
                    McpAppsRoutedMethod::ResourcesRead,
                    "resources/read",
                    json!({"uri": "test://private"}),
                ),
            ] {
                let oversized = large_apps_complete_result(method, true);
                let bounded = large_apps_complete_result(method, false);
                assert_large_apps_frame_admission(method, &oversized, true);
                assert_large_apps_frame_admission(method, &bounded, false);
                let mut oversized_core = oversized;
                oversized_core["resultType"] = json!("complete");
                let mut bounded_core = bounded.clone();
                bounded_core["resultType"] = json!("complete");
                let (address, peer) = server_input_http_peer(vec![
                    server_input_required("private-round"),
                    oversized_core,
                    bounded_core,
                ]);
                let cx = Cx::current().unwrap();
                let mut client = server_input_http_client(&cx, address).await;
                let effects =
                    ServerInputEffects::new(server_input_response(), ServerInputDecision::Respond);
                let calls = Arc::clone(&effects.calls);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;

                let refused = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "completed-operation",
                    wire_method,
                    params.clone(),
                )
                .await;
                assert_eq!(
                    refused,
                    json!({
                        "jsonrpc": "2.0", "id": "completed-operation",
                        "error": {"code": -32000, "message": "MCP Apps request rejected"}
                    })
                );
                assert!(!refused.to_string().contains("private-completed-operation"));
                assert_eq!(calls.lock().unwrap().len(), 1);

                // A new explicit request reuses the retired View correlation.
                // The completed effect must not be retried by the Host.
                let accepted = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "completed-operation",
                    wire_method,
                    params,
                )
                .await;
                assert_eq!(accepted["result"], bounded);
                assert_eq!(calls.lock().unwrap().len(), 1);
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), 4);
                assert_eq!(requests[0]["method"], "server/discover");
                assert!(
                    requests[1..]
                        .iter()
                        .all(|request| request["method"] == wire_method)
                );
                assert_eq!(requests[2]["params"]["requestState"], "private-round");
                assert!(requests[3]["params"].get("requestState").is_none());
            }
        });
    }

    #[test]
    fn public_http_apps_server_input_completes_tool_and_resource_with_fresh_core_ids() {
        let (address, peer) = server_input_http_peer(vec![
            server_input_required("tool-state"),
            server_input_complete(),
            server_input_required("resource-state"),
            json!({"resultType":"complete","contents":[{"uri":"test://private","text":"read completed"}],"ttlMs":0,"cacheScope":"private"}),
        ]);
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let effects = ServerInputEffects::new(server_input_response(), ServerInputDecision::Respond);
            let calls = Arc::clone(&effects.calls);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let tool = stateful_wire_request(&mut host, &mut view, &cx, "view-tool", "tools/call", json!({
                "name":"server_echo", "arguments":{"value":7}, "_meta":{"progressToken":"view-progress"}
            })).await;
            assert_eq!(tool["result"], json!({"content":[{"type":"text","text":"completed core operation"}]}));
            let read = stateful_wire_request(&mut host, &mut view, &cx, "view-read", "resources/read", json!({"uri":"test://private"})).await;
            assert_eq!(read["result"], json!({"contents":[{"uri":"test://private","text":"read completed"}],"ttlMs":0,"cacheScope":"private"}));
            assert_eq!(*calls.lock().unwrap(), vec![
                json!({"params":{"name":"server_echo","arguments":{"value":7}},"state":"tool-state"}),
                json!({"params":{"uri":"test://private"},"state":"resource-state"}),
            ]);
            // The next response is this independent request, proving both
            // composed operations emitted exactly one terminal Apps response.
            assert_eq!(stateful_wire_request(&mut host, &mut view, &cx, "alive", "ping", json!({})).await["result"], json!({}));
        });
        let requests = peer.join().unwrap();
        for (initial, retry, state) in [
            (&requests[1], &requests[2], "tool-state"),
            (&requests[3], &requests[4], "resource-state"),
        ] {
            assert_eq!(initial["method"], retry["method"]);
            assert_eq!(initial["params"]["_meta"], retry["params"]["_meta"]);
            assert_eq!(retry["params"]["requestState"], state);
            assert_eq!(retry["params"]["inputResponses"], server_input_response());
            let mut retried = retry["params"].clone();
            retried.as_object_mut().unwrap().remove("requestState");
            retried.as_object_mut().unwrap().remove("inputResponses");
            assert_eq!(
                retried, initial["params"],
                "retry preserves the admitted arguments and core metadata"
            );
            assert!(
                !retry.to_string().contains("view-"),
                "View IDs and progress must remain on the Apps carrier"
            );
        }
    }

    #[test]
    fn public_http_apps_server_input_requires_host_consent_and_exact_round_responses() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (response, decision, unadvertised, expected_calls) in [
                (json!({"other":server_input_response()["sample"]}), ServerInputDecision::Respond, false, 1),
                (json!({"sample":{"roots":[]}}), ServerInputDecision::Respond, false, 1),
                (json!({}), ServerInputDecision::Respond, false, 1),
                (server_input_response(), ServerInputDecision::Refuse, false, 1),
                (server_input_response(), ServerInputDecision::CancelBeforeReturn, false, 1),
                (server_input_response(), ServerInputDecision::Respond, true, 0),
            ] {
                let cx = Cx::current().unwrap();
                let mut input = server_input_required("private-state");
                if unadvertised {
                    input["inputRequests"]["unadvertised-roots"] = json!({"method":"roots/list"});
                }
                let (address, peer) = server_input_http_peer(vec![input, server_input_complete()]);
                let mut client = server_input_http_client(&cx, address).await;
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let effects = ServerInputEffects::new(response, decision);
                let calls = Arc::clone(&effects.calls);
                let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let rejected = stateful_wire_request(&mut host, &mut view, &cx, "view-call", "tools/call", json!({"name":"needs-input"})).await;
                assert_eq!(rejected, json!({"jsonrpc":"2.0","id":"view-call","error":{"code":-32_000,"message":"MCP Apps request rejected"}}));
                assert_eq!(calls.lock().unwrap().len(), expected_calls);
                let healthy = stateful_wire_request(&mut host, &mut view, &cx, "view-call", "tools/call", json!({"name":"healthy"})).await;
                assert!(healthy.get("result").is_some(), "a rejected round must release its Apps correlation");
                drop(host);
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), 3);
                assert_eq!(requests[2]["params"]["name"], "healthy", "denial must not send a continuation");
                assert!(requests[2]["params"].get("requestState").is_none());
                assert!(requests[2]["params"].get("inputResponses").is_none());
            }
        });
    }

    #[test]
    fn public_http_apps_server_input_default_denies_even_after_other_effect_composition() {
        let (address, peer) = server_input_http_peer(vec![
            server_input_required("private-state"),
            server_input_complete(),
        ]);
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let earlier =
                ServerInputEffects::new(server_input_response(), ServerInputDecision::Respond);
            let earlier_calls = Arc::clone(&earlier.calls);
            let mut host = client
                .mcp_apps_wire_host(transport, wire_configuration())
                .unwrap()
                .with_effects(earlier)
                .with_effects(());
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let rejected = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "view-call",
                "tools/call",
                json!({"name":"needs-input"}),
            )
            .await;
            assert!(rejected.get("error").is_some());
            assert!(
                earlier_calls.lock().unwrap().is_empty(),
                "replaced effects cannot supply another Host's consent"
            );
            assert!(
                stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "healthy",
                    "tools/call",
                    json!({"name":"healthy"})
                )
                .await
                .get("result")
                .is_some()
            );
        });
        let requests = peer.join().unwrap();
        assert_eq!(requests[2]["params"]["name"], "healthy");
    }

    #[test]
    fn public_http_apps_server_input_bounds_rounds_and_cumulative_response_bytes() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for byte_limit in [false, true] {
                let cx = Cx::current().unwrap();
                let rounds = if byte_limit {
                    2
                } else {
                    crate::MAX_MRTR_CONTINUATION_ROUNDS + 1
                };
                let mut results: Vec<Value> = (0..rounds)
                    .map(|round| server_input_required(&format!("round-{round}")))
                    .collect();
                results.push(server_input_complete());
                let (address, peer) = server_input_http_peer(results);
                let mut client = server_input_http_client(&cx, address).await;
                let mut response = server_input_response();
                if byte_limit {
                    response["sample"]["content"]["text"] = json!("x".repeat(600 * 1024));
                }
                let effects = ServerInputEffects::new(response, ServerInputDecision::Respond);
                let calls = Arc::clone(&effects.calls);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let rejected = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "bounded",
                    "tools/call",
                    json!({"name":"needs-input","arguments":{"value":7}}),
                )
                .await;
                assert!(rejected.get("error").is_some());
                assert_eq!(
                    calls.lock().unwrap().len(),
                    if byte_limit {
                        2
                    } else {
                        crate::MAX_MRTR_CONTINUATION_ROUNDS
                    }
                );
                assert!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "healthy",
                        "tools/call",
                        json!({"name":"healthy"})
                    )
                    .await
                    .get("result")
                    .is_some()
                );
                drop(host);
                let requests = peer.join().unwrap();
                assert_eq!(requests.len(), rounds + 2);
                assert_eq!(requests.last().unwrap()["params"]["name"], "healthy");
                for (index, request) in requests.iter().enumerate().take(rounds + 1).skip(2) {
                    assert_eq!(
                        request["params"]["requestState"],
                        format!("round-{}", index - 2)
                    );
                    assert_eq!(request["params"]["arguments"], json!({"value":7}));
                }
            }
        });
    }

    #[test]
    fn public_http_apps_server_input_cancellation_drops_only_its_owner_and_never_retries() {
        let (address, peer) = server_input_http_peer(vec![
            server_input_required("cancelled-state"),
            server_input_complete(),
        ]);
        let (sibling_address, sibling_peer) = server_input_http_peer(vec![
            server_input_required("sibling-state"),
            server_input_complete(),
            server_input_complete(),
        ]);
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = server_input_http_client(&cx, address).await;
            let effects = ServerInputEffects::new(server_input_response(), ServerInputDecision::Pending);
            let calls = Arc::clone(&effects.calls);
            let dropped = Arc::clone(&effects.dropped);
            let cancellation = Arc::clone(&effects.cancellation);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":"same-view-id","method":"tools/call","params":{"name":"needs-input"}}).to_string()).await.unwrap();
            let mut pending = Box::pin(host.process_next(&cx));
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                if calls.lock().unwrap().is_empty() { Poll::Pending } else { Poll::Ready(()) }
            }).await;
            assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
            let mut sibling_client = server_input_http_client(&cx, sibling_address).await;
            let (sibling_transport, mut sibling_view) = mcp_apps_in_memory_wire_pair(8);
            let sibling_effects = ServerInputEffects::new(server_input_response(), ServerInputDecision::Respond);
            let sibling_calls = Arc::clone(&sibling_effects.calls);
            let mut sibling_host = sibling_client.mcp_apps_wire_host(sibling_transport, wire_configuration()).unwrap().with_effects(sibling_effects);
            activate_stateful_wire_host(&mut sibling_host, &mut sibling_view, &cx, None).await;
            assert!(stateful_wire_request(&mut sibling_host, &mut sibling_view, &cx, "same-view-id", "tools/call", json!({"name":"sibling-input"})).await.get("result").is_some());
            assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
            assert!(!cancellation.lock().unwrap().as_ref().unwrap().is_cancel_requested());
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"same-view-id"}}).to_string()).await.unwrap();
            pending.await.unwrap();
            assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
            assert!(cancellation.lock().unwrap().as_ref().unwrap().is_cancel_requested());
            // No cancelled terminal may precede this new response, and reuse
            // of the same View ID must not inherit the abandoned core round.
            let healthy = stateful_wire_request(&mut host, &mut view, &cx, "same-view-id", "tools/call", json!({"name":"healthy"})).await;
            assert_eq!(healthy["result"], json!({"content":[{"type":"text","text":"completed core operation"}]}));
            assert_eq!(calls.lock().unwrap().len(), 1);
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            assert!(stateful_wire_request(&mut sibling_host, &mut sibling_view, &cx, "same-view-id", "tools/call", json!({"name":"sibling-healthy"})).await.get("result").is_some());
            assert_eq!(sibling_calls.lock().unwrap().len(), 1);
        });
        let requests = peer.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2]["params"]["name"], "healthy");
        assert!(requests[2]["params"].get("requestState").is_none());
        let sibling_requests = sibling_peer.join().unwrap();
        assert_eq!(sibling_requests.len(), 4);
        assert_eq!(
            sibling_requests[2]["params"]["requestState"],
            "sibling-state"
        );
        assert_eq!(sibling_requests[3]["params"]["name"], "sibling-healthy");
    }

    #[cfg(all(unix, feature = "tasks"))]
    #[test]
    fn public_stdio_apps_server_task_completes_with_host_input_and_per_call_creation_consent() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let script = r#"
IFS= read -r discovery || exit 91
case "$discovery" in *server/discover*io.modelcontextprotocol/ui*) ;; *) exit 92 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"extensions":{"io.modelcontextprotocol/ui":{},"io.modelcontextprotocol/tasks":{}}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"apps-task-stdio","version":"1"}}}}'
IFS= read -r catalog || exit 120
case "$catalog" in *'"method":"tools/list"'*'"id":2'*) ;; *) exit 121 ;; esac
case "$catalog" in *io.modelcontextprotocol/tasks*|*view-task-id*) exit 122 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[{"name":"server_task","inputSchema":{"type":"object"}},{"name":"ordinary","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r first || exit 93
case "$first" in *'"id":3'*) ;; *) exit 94 ;; esac
case "$first" in *'"method":"tools/call"'*) ;; *) exit 95 ;; esac
case "$first" in *'"io.modelcontextprotocol/tasks":{}'*) ;; *) exit 96 ;; esac
case "$first" in *view-task-id*|*taskId*) exit 97 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"resultType":"task","taskId":"private-server-task","status":"working","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"pollIntervalMs":1}}'
IFS= read -r get || exit 98
case "$get" in *'"id":4'*) ;; *) exit 99 ;; esac
case "$get" in *'"method":"tasks/get"'*) ;; *) exit 100 ;; esac
case "$get" in *'"taskId":"private-server-task"'*) ;; *) exit 101 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"resultType":"complete","taskId":"private-server-task","status":"input_required","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:01.000Z","ttlMs":null,"pollIntervalMs":1,"inputRequests":{"sample":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"Review this View"}}],"maxTokens":32}}}}}'
IFS= read -r update || exit 102
case "$update" in *'"id":5'*) ;; *) exit 103 ;; esac
case "$update" in *'"method":"tasks/update"'*) ;; *) exit 104 ;; esac
case "$update" in *'"taskId":"private-server-task"'*) ;; *) exit 105 ;; esac
case "$update" in *'"inputResponses":{"sample":'*) ;; *) exit 106 ;; esac
case "$update" in *host-approved*) ;; *) exit 107 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":5,"result":{"resultType":"complete"}}'
IFS= read -r final || exit 108
case "$final" in *'"id":6'*) ;; *) exit 109 ;; esac
case "$final" in *'"method":"tasks/get"'*) ;; *) exit 110 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":6,"result":{"resultType":"complete","taskId":"private-server-task","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:02.000Z","ttlMs":null,"result":{"content":[{"type":"text","text":"stdio Task completed"}]}}}'
IFS= read -r ordinary_catalog || exit 123
case "$ordinary_catalog" in *'"method":"tools/list"'*'"id":7'*) ;; *) exit 124 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete","tools":[{"name":"ordinary","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r ordinary || exit 111
case "$ordinary" in *'"id":8'*) ;; *) exit 112 ;; esac
case "$ordinary" in *'"method":"tools/call"'*) ;; *) exit 113 ;; esac
case "$ordinary" in *io.modelcontextprotocol/tasks*|*private-server-task*|*inputResponses*) exit 114 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":8,"result":{"resultType":"complete","content":[{"type":"text","text":"ordinary call completed"}]}}'
IFS= read -r fallback || exit 115
case "$fallback" in *'"id":9'*) ;; *) exit 116 ;; esac
case "$fallback" in *'"method":"tools/call"'*) ;; *) exit 117 ;; esac
case "$fallback" in *'"name":"fallback"'*) ;; *) exit 118 ;; esac
case "$fallback" in *io.modelcontextprotocol/tasks*|*private-server-task*|*inputResponses*) exit 119 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":9,"result":{"resultType":"complete","content":[{"type":"text","text":"fallback call completed"}]}}'
exec sleep 10
"#;
            let mut client = crate::ClientBuilder::new()
                .protocol_plan(crate::ClientProtocolPlan::stdio(fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly))
                .capabilities(fastmcp_protocol::ClientCapabilities {
                    sampling: Some(fastmcp_protocol::SamplingCapability::default()),
                    ..fastmcp_protocol::ClientCapabilities::default()
                })
                .mcp_apps(fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.into()]).unwrap())
                .request_timeout_policy(crate::RequestTimeoutPolicy::new(std::time::Duration::from_secs(5), std::time::Duration::from_secs(5)).unwrap())
                .connect_stdio_with_cx(&cx, "sh", &["-c", script]).await.unwrap();
            let effects = ServerTaskEffects::new();
            let calls = Arc::clone(&effects.input.calls);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let result = stateful_wire_request(&mut host, &mut view, &cx, "view-task-id", "tools/call", json!({"name":"server_task"})).await;
            assert_eq!(result["result"], json!({"content":[{"type":"text","text":"stdio Task completed"}]}));
            assert!(!result.to_string().contains("private-server-task"));
            assert_eq!(*calls.lock().unwrap(), vec![json!({"params":{"name":"server_task"},"state":null})]);
            drop(host);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap();
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            assert_eq!(stateful_wire_request(&mut host, &mut view, &cx, "ordinary", "tools/call", json!({"name":"ordinary"})).await["result"]["content"][0]["text"], "ordinary call completed");
            drop(host);
            // Exercise the portable fallback directly on Unix as well. It
            // must not restore Tasks when admitting its prepared request.
            let fallback = client
                .forward_mcp_apps_reused_core(
                    &cx,
                    &McpRequestCancellation::default(),
                    McpAppsRoutedMethod::ToolsCall,
                    Some(json!({"name":"fallback"})),
                )
                .await
                .unwrap();
            assert_eq!(fallback["content"][0]["text"], "fallback call completed");
            client.close_with_cx(&cx).await.unwrap();
        });
    }

    #[cfg(all(unix, feature = "tasks"))]
    #[test]
    fn public_stdio_apps_remote_task_cancellation_uses_private_handle_and_fresh_request() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for allowed in [false, true] {
                let cx = Cx::current().unwrap();
                let script = r#"
IFS= read -r discovery || exit 91
case "$discovery" in *server/discover*io.modelcontextprotocol/ui*) ;; *) exit 92 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"extensions":{"io.modelcontextprotocol/ui":{},"io.modelcontextprotocol/tasks":{}}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"apps-cancel-stdio","version":"1"}}}}'
IFS= read -r catalog || exit 93
case "$catalog" in *'"method":"tools/list"'*'"id":2'*) ;; *) exit 94 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[{"name":"server_task","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r call || exit 95
case "$call" in *'"method":"tools/call"'*'"id":3'*) ;; *) exit 96 ;; esac
case "$call" in *'"io.modelcontextprotocol/tasks":{}'*) ;; *) exit 97 ;; esac
case "$call" in *private-view-cancel*) exit 98 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"resultType":"task","taskId":"private-server-task","status":"input_required","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:01.000Z","ttlMs":null,"pollIntervalMs":1,"inputRequests":{"sample":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"Review this View"}}],"maxTokens":32}}}}}'
catalog_id=4
call_id=5
if [ "$1" = yes ]; then
    IFS= read -r cancel || exit 99
    case "$cancel" in *'"method":"tasks/cancel"'*'"id":4'*) ;; *) exit 100 ;; esac
    case "$cancel" in *'"taskId":"private-server-task"'*) ;; *) exit 101 ;; esac
    case "$cancel" in *private-view-cancel*|*inputResponses*) exit 102 ;; esac
    printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"resultType":"complete"}}'
    catalog_id=5
    call_id=6
fi
IFS= read -r healthy_catalog || exit 103
case "$healthy_catalog" in *'"method":"tools/list"'*"\"id\":$catalog_id"*) ;; *) exit 104 ;; esac
printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","tools":[{"name":"healthy","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}\n' "$catalog_id"
IFS= read -r healthy || exit 105
case "$healthy" in *'"method":"tools/call"'*"\"id\":$call_id"*) ;; *) exit 106 ;; esac
case "$healthy" in *'"name":"healthy"'*) ;; *) exit 107 ;; esac
case "$healthy" in *private-server-task*|*inputResponses*) exit 108 ;; esac
printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[{"type":"text","text":"healthy after cancellation"}]}}\n' "$call_id"
exec sleep 10
"#;
                let mut client = crate::ClientBuilder::new()
                    .protocol_plan(crate::ClientProtocolPlan::stdio(
                        fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
                    ))
                    .capabilities(fastmcp_protocol::ClientCapabilities {
                        sampling: Some(fastmcp_protocol::SamplingCapability::default()),
                        ..fastmcp_protocol::ClientCapabilities::default()
                    })
                    .mcp_apps(
                        fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![
                            fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.into(),
                        ])
                        .unwrap(),
                    )
                    .request_timeout_policy(
                        crate::RequestTimeoutPolicy::new(
                            std::time::Duration::from_secs(5),
                            std::time::Duration::from_secs(5),
                        )
                        .unwrap(),
                    )
                    .connect_stdio_with_cx(
                        &cx,
                        "sh",
                        &["-c", script, "apps-cancel-peer", if allowed { "yes" } else { "no" }],
                    )
                    .await
                    .unwrap();
                let mut effects = ServerTaskEffects::new();
                effects.input.decision = ServerInputDecision::Pending;
                effects.cancellation_allowed = allowed;
                let calls = Arc::clone(&effects.input.calls);
                let reviews = Arc::clone(&effects.cancellation_reviews);
                let dropped = Arc::clone(&effects.input.dropped);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = client
                    .mcp_apps_wire_host(transport, wire_configuration())
                    .unwrap()
                    .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":"private-view-cancel","method":"tools/call","params":{"name":"server_task"}}).to_string(),
                )
                .await
                .unwrap();
                let mut pending = Box::pin(host.process_next(&cx));
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    if calls.lock().unwrap().is_empty() {
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"private-view-cancel"}}).to_string(),
                )
                .await
                .unwrap();
                pending.await.unwrap();
                assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
                assert_eq!(reviews.lock().unwrap().len(), 1);
                let successor = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "private-view-cancel",
                    "tools/call",
                    json!({"name":"healthy"}),
                )
                .await;
                assert_eq!(successor["result"]["content"][0]["text"], "healthy after cancellation");
                assert_eq!(reviews.lock().unwrap().len(), 1);
                drop(host);
                client.close_with_cx(&cx).await.unwrap();
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn public_stdio_apps_server_input_completes_sampling_and_state_only_rounds() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let script = r#"
IFS= read -r discovery || exit 91
case "$discovery" in *server/discover*io.modelcontextprotocol/ui*) ;; *) exit 92 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"resources":{},"extensions":{"io.modelcontextprotocol/ui":{}}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"apps-mrtr-stdio","version":"1"}}}}'
IFS= read -r catalog || exit 106
case "$catalog" in *'"method":"tools/list"'*'"id":2'*) ;; *) exit 107 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[{"name":"server_echo","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r first || exit 93
case "$first" in *'"id":3'*) ;; *) exit 94 ;; esac
case "$first" in *'"method":"tools/call"'*) ;; *) exit 94 ;; esac
case "$first" in *'"arguments":{"value":7}'*) ;; *) exit 94 ;; esac
case "$first" in *'"name":"server_echo"'*) ;; *) exit 94 ;; esac
case "$first" in *requestState*|*inputResponses*|*view-tool*) exit 95 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required","requestState":"stdio-sampling-state","inputRequests":{"sample":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"Review this View"}}],"maxTokens":32}}}}}'
IFS= read -r retry || exit 96
case "$retry" in *'"id":4'*) ;; *) exit 97 ;; esac
case "$retry" in *'"method":"tools/call"'*) ;; *) exit 97 ;; esac
case "$retry" in *'"arguments":{"value":7}'*) ;; *) exit 97 ;; esac
case "$retry" in *'"inputResponses":{"sample":'*) ;; *) exit 98 ;; esac
case "$retry" in *'host-approved answer'*) ;; *) exit 98 ;; esac
case "$retry" in *'"name":"server_echo"'*) ;; *) exit 98 ;; esac
case "$retry" in *'"requestState":"stdio-sampling-state"'*) ;; *) exit 98 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"resultType":"complete","content":[{"type":"text","text":"stdio completed"}]}}'
IFS= read -r read || exit 99
case "$read" in *'"id":5'*) ;; *) exit 100 ;; esac
case "$read" in *'"method":"resources/read"'*) ;; *) exit 100 ;; esac
case "$read" in *'"uri":"test://private"'*) ;; *) exit 100 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":5,"result":{"resultType":"input_required","requestState":"stdio-state-only"}}'
IFS= read -r resumed || exit 101
case "$resumed" in *'"id":6'*) ;; *) exit 102 ;; esac
case "$resumed" in *'"method":"resources/read"'*) ;; *) exit 102 ;; esac
case "$resumed" in *'"requestState":"stdio-state-only"'*) ;; *) exit 102 ;; esac
case "$resumed" in *'"uri":"test://private"'*) ;; *) exit 102 ;; esac
case "$resumed" in *inputResponses*|*stdio-sampling-state*|*view-read*) exit 103 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":6,"result":{"resultType":"complete","contents":[{"uri":"test://private","text":"stdio read completed"}],"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r ping || exit 104
case "$ping" in *'"id":7'*) ;; *) exit 105 ;; esac
case "$ping" in *'"method":"server/discover"'*) ;; *) exit 105 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":7,"result":{}}'
exec sleep 10
"#;
            let mut client = crate::ClientBuilder::new()
                .protocol_plan(crate::ClientProtocolPlan::stdio(fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly))
                .capabilities(fastmcp_protocol::ClientCapabilities {
                    sampling: Some(fastmcp_protocol::SamplingCapability::default()),
                    ..fastmcp_protocol::ClientCapabilities::default()
                })
                .mcp_apps(fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![
                    fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.into(),
                ]).unwrap())
                .request_timeout_policy(crate::RequestTimeoutPolicy::new(
                    std::time::Duration::from_secs(5), std::time::Duration::from_secs(5),
                ).unwrap())
                .connect_stdio_with_cx(&cx, "sh", &["-c", script]).await.unwrap();
            let effects = ServerInputEffects::new(server_input_response(), ServerInputDecision::Respond);
            let calls = Arc::clone(&effects.calls);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client.mcp_apps_wire_host(transport, wire_configuration()).unwrap().with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let tool = stateful_wire_request(&mut host, &mut view, &cx, "view-tool", "tools/call", json!({"name":"server_echo","arguments":{"value":7}})).await;
            assert_eq!(tool["result"]["content"][0]["text"], "stdio completed");
            let read = stateful_wire_request(&mut host, &mut view, &cx, "view-read", "resources/read", json!({"uri":"test://private"})).await;
            assert_eq!(read["result"]["contents"][0]["text"], "stdio read completed");
            assert_eq!(*calls.lock().unwrap(), vec![
                json!({"params":{"name":"server_echo","arguments":{"value":7}},"state":"stdio-sampling-state"}),
                json!({"params":{"uri":"test://private"},"state":"stdio-state-only"}),
            ]);
            assert_eq!(stateful_wire_request(&mut host, &mut view, &cx, "alive", "ping", json!({})).await["result"], json!({}));
            drop(host);
            client.ping_with_cx(&cx, &McpRequestCancellation::default()).await.unwrap();
            client.close_with_cx(&cx).await.unwrap();
        });
    }

    struct ComposedEffects {
        allow: bool,
        events: Arc<Mutex<Vec<Value>>>,
    }

    #[allow(
        clippy::unused_async_trait_impl,
        reason = "embedder decisions commit synchronously through async effect hooks"
    )]
    impl McpAppsWireHostEffects for ComposedEffects {
        async fn update_model_context(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: &McpAppsUpdateModelContextParams,
        ) -> Result<(), McpAppsHostError> {
            wire_policy_checkpoint(cx, cancellation)?;
            if !self.allow {
                return Err(wire_policy_denied());
            }
            self.events.lock().unwrap().push(json!({"context": params}));
            Ok(())
        }

        async fn approve_view_tool_call(
            &mut self,
            _cx: &Cx,
            tool: &McpAppsViewTool,
            params: &McpAppsToolCallParams,
        ) -> Result<(), McpAppsHostError> {
            if !self.allow {
                return Err(wire_policy_denied());
            }
            assert_eq!(tool.descriptor().name, params.name);
            self.events
                .lock()
                .unwrap()
                .push(json!({"approved": params.name}));
            Ok(())
        }

        fn cancelled(
            &mut self,
            _cx: &Cx,
            request_id: &McpAppsJsonRpcRequestId,
            params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            assert_eq!(params.request_id.as_ref(), Some(request_id));
            self.events
                .lock()
                .unwrap()
                .push(json!({"cancelled": request_id}));
            Ok(())
        }
    }

    #[cfg(unix)]
    async fn initialize_composed_view<P: McpAppsWireHostPolicy>(
        cx: &Cx,
        host: &mut McpAppsWireHost<McpAppsInMemoryWireHostTransport, P>,
        view: &mut McpAppsInMemoryWireViewTransport,
    ) {
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "id": "initialize", "method": "ui/initialize",
                "params": {
                    "appInfo": {"name": "composed-effects-view", "version": "1"},
                    "appCapabilities": {},
                    "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        let initialized: Value =
            serde_json::from_str(&view.receive_from_host(cx).await.unwrap()).unwrap();
        assert_eq!(initialized["id"], "initialize");
        assert_eq!(
            initialized["result"]["hostCapabilities"]["serverTools"],
            json!({})
        );
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "method": "ui/notifications/initialized"
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
    }

    #[cfg(unix)]
    async fn composed_effects_stdio_client(cx: &Cx, cancel_tool: bool) -> crate::Client {
        let opening = r#"
IFS= read -r discovery || exit 91
case "$discovery" in *server/discover*io.modelcontextprotocol/ui*) ;; *) exit 92 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"extensions":{"io.modelcontextprotocol/ui":{}}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"composed-effects-peer","version":"1"}}}}'
IFS= read -r catalog || exit 107
case "$catalog" in *'"method":"tools/list"'*'"id":2'*) ;; *) exit 108 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[{"name":"server_echo","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r tool || exit 93
case "$tool" in *'"method":"tools/call"'*) ;; *) exit 94 ;; esac
case "$tool" in *'"id":3'*) ;; *) exit 95 ;; esac
case "$tool" in *'"name":"server_echo"'*) ;; *) exit 96 ;; esac
case "$tool" in *'"arguments":{"value":7}'*) ;; *) exit 97 ;; esac
case "$tool" in *view-call*|*ui/update-model-context*) exit 98 ;; esac
"#;
        let execution = if cancel_tool {
            r#"
IFS= read -r cancelled || exit 101
case "$cancelled" in *'"method":"notifications/cancelled"'*) ;; *) exit 102 ;; esac
case "$cancelled" in *'"requestId":3'*) ;; *) exit 103 ;; esac
"#
        } else {
            r#"
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","content":[{"type":"text","text":"real core result"}]}}'
"#
        };
        let ending = r#"
IFS= read -r ping || exit 104
case "$ping" in *'"method":"server/discover"'*) ;; *) exit 105 ;; esac
case "$ping" in *'"id":4'*) ;; *) exit 106 ;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{}}'
exec sleep 10
"#;
        let script = format!("{opening}\n{execution}\n{ending}");
        let client = crate::ClientBuilder::new()
            .protocol_plan(crate::ClientProtocolPlan::stdio(
                fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
            ))
            .mcp_apps(
                fastmcp_protocol::extensions::McpAppsClientSettings::new(vec![
                    fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE.to_owned(),
                ])
                .unwrap(),
            )
            .request_timeout_policy(
                crate::RequestTimeoutPolicy::new(
                    std::time::Duration::from_secs(5),
                    std::time::Duration::from_secs(5),
                )
                .unwrap(),
            )
            .connect_stdio_with_cx(cx, "sh", &["-c", &script])
            .await
            .expect("public discovery must negotiate Apps with the real subprocess");
        assert!(client.mcp_apps_active());
        client
    }

    #[cfg(unix)]
    async fn composed_effects_context_and_core_case(cx: &Cx, allow: bool) {
        let mut client = composed_effects_stdio_client(cx, false).await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
        let mut configuration = wire_configuration();
        configuration.host_capabilities.update_model_context =
            Some(serde_json::from_value(json!({"text": {}})).unwrap());
        let mut host = client
            .mcp_apps_wire_host(transport, configuration)
            .unwrap()
            .with_effects(ComposedEffects {
                allow,
                events: Arc::clone(&events),
            });
        initialize_composed_view(cx, &mut host, &mut view).await;
        let replacement = json!({"content": [{"type": "text", "text": "selected row"}]});
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "id": "context", "method": "ui/update-model-context",
                "params": replacement
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        let response: Value =
            serde_json::from_str(&view.receive_from_host(cx).await.unwrap()).unwrap();
        assert_eq!(response["id"], "context");
        if allow {
            assert_eq!(response["result"], json!({}));
            assert_eq!(
                serde_json::to_value(host.model_context().unwrap()).unwrap(),
                replacement
            );
            assert_eq!(
                *events.lock().unwrap(),
                vec![json!({"context": replacement})]
            );
        } else {
            assert!(response["error"].is_object());
            assert!(host.model_context().is_none());
            assert!(
                events.lock().unwrap().is_empty(),
                "denied context must have no embedder effect"
            );
        }
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "id": "view-call", "method": "tools/call",
                "params": {"name": "server_echo", "arguments": {"value": 7}}
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        let response: Value =
            serde_json::from_str(&view.receive_from_host(cx).await.unwrap()).unwrap();
        assert_eq!(
            response,
            json!({
                "jsonrpc": "2.0", "id": "view-call",
                "result": {"content": [{"type": "text", "text": "real core result"}]}
            })
        );
        assert_eq!(host.model_context().is_some(), allow);
        assert_eq!(events.lock().unwrap().len(), usize::from(allow));
        drop(host);
        client
            .ping_with_cx(cx, &McpRequestCancellation::default())
            .await
            .expect(
                "the core client must remain usable after both effect and forwarding operations",
            );
        client.close_with_cx(cx).await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn composed_wire_effects_context_and_real_core_forwarding_positive() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            composed_effects_context_and_core_case(&cx, true).await;
        });
    }

    #[cfg(unix)]
    #[test]
    fn composed_wire_effects_context_and_real_core_forwarding_planted_negative() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            composed_effects_context_and_core_case(&cx, false).await;
        });
    }

    #[cfg(unix)]
    #[test]
    fn composed_wire_effects_cancellation_preserves_core_cleanup() {
        struct CancellationObserver(Arc<Mutex<Vec<Value>>>);
        impl McpAppsWireHostEffects for CancellationObserver {
            fn cancelled(
                &mut self,
                _cx: &Cx,
                request_id: &McpAppsJsonRpcRequestId,
                _params: &McpAppsCancelledControlParams,
            ) -> Result<(), McpAppsHostError> {
                self.0.lock().unwrap().push(json!({"observed": request_id}));
                Ok(())
            }
        }

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut client = composed_effects_stdio_client(&cx, true).await;
            let next_id = Arc::clone(&client.next_id);
            let events = Arc::new(Mutex::new(Vec::new()));
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = client
                .mcp_apps_wire_host(transport, wire_configuration())
                .unwrap()
                .with_effects(ComposedEffects {
                    allow: true,
                    events: Arc::clone(&events),
                })
                .with_effects(CancellationObserver(Arc::clone(&events)));
            initialize_composed_view(&cx, &mut host, &mut view).await;
            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0", "id": "view-call", "method": "tools/call",
                    "params": {"name": "server_echo", "arguments": {"value": 7}}
                })
                .to_string(),
            )
            .await
            .unwrap();
            // Advance past admission to the real tool RPC before cancelling
            // this View call. Cancelling the catalog is covered separately.
            let mut pending = Box::pin(host.process_next(&cx));
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                if next_id.load(std::sync::atomic::Ordering::SeqCst) >= 4 {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": "view-call"}
                })
                .to_string(),
            )
            .await
            .unwrap();
            pending.await.unwrap();
            assert_eq!(
                *events.lock().unwrap(),
                vec![
                    json!({"cancelled": "view-call"}),
                    json!({"observed": "view-call"}),
                ]
            );
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            drop(host);
            client
                .ping_with_cx(&cx, &McpRequestCancellation::default())
                .await
                .expect(
                    "the subprocess must observe exact core cancellation before its next request",
                );
            client.close_with_cx(&cx).await.unwrap();
        });
    }

    #[test]
    fn closed_wire_cancellation_errors_retire_once_and_notify_every_owner() {
        struct CancellationStep {
            name: &'static str,
            fail: bool,
            events: Arc<Mutex<Vec<&'static str>>>,
        }

        impl McpAppsWireHostEffects for CancellationStep {
            fn cancelled(
                &mut self,
                _cx: &Cx,
                _request_id: &McpAppsJsonRpcRequestId,
                _params: &McpAppsCancelledControlParams,
            ) -> Result<(), McpAppsHostError> {
                self.events.lock().unwrap().push(self.name);
                if self.fail {
                    Err(McpError::invalid_request(self.name).into())
                } else {
                    Ok(())
                }
            }
        }

        struct PendingCancellationPolicy {
            cancellation: CancellationStep,
            entered: Arc<std::sync::atomic::AtomicBool>,
            dropped: Arc<std::sync::atomic::AtomicBool>,
        }

        impl McpAppsWireHostPolicy for PendingCancellationPolicy {
            async fn dispatch_reused_request(
                &mut self,
                _cx: &Cx,
                _cancellation: &McpRequestCancellation,
                _method: McpAppsRoutedMethod,
                _params: Option<Value>,
            ) -> Result<Value, McpAppsHostError> {
                let _drop = ServerInputDrop(Arc::clone(&self.dropped));
                self.entered
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                std::future::pending().await
            }

            fn cancelled(
                &mut self,
                cx: &Cx,
                request_id: &McpAppsJsonRpcRequestId,
                params: &McpAppsCancelledControlParams,
            ) -> Result<(), McpAppsHostError> {
                assert!(self.dropped.load(std::sync::atomic::Ordering::SeqCst));
                self.cancellation.cancelled(cx, request_id, params)
            }
        }

        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            for failures in [0_u8, 1, 2, 4, 8, 15] {
                let events = Arc::new(Mutex::new(Vec::new()));
                let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let step = |name, bit| CancellationStep {
                    name,
                    fail: failures & bit != 0,
                    events: Arc::clone(&events),
                };
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    wire_configuration(),
                    PendingCancellationPolicy {
                        cancellation: step("forwarding", 1),
                        entered: Arc::clone(&entered),
                        dropped: Arc::clone(&dropped),
                    },
                    activation_proof(),
                )
                .with_effects(step("first", 2))
                .with_effects(step("second", 4))
                .with_effects(step("outer", 8));
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let sibling = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                // Settle `sibling` into its retained completed state without
                // taking its response yet: while a Host request is still
                // incomplete, `process_next_frame` deliberately defers new
                // View requests until it settles.
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc": "2.0", "id": sibling, "result": {}}).to_string(),
                )
                .await
                .unwrap();
                host.process_next(&cx).await.unwrap();
                view.send_to_host(
                    &cx,
                    json!({
                        "jsonrpc": "2.0", "id": "view-call", "method": "tools/call",
                        "params": {"name": "pending"}
                    })
                    .to_string(),
                )
                .await
                .unwrap();
                let mut pending = Box::pin(host.process_next(&cx));
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    if entered.load(std::sync::atomic::Ordering::SeqCst) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                let cancelled = json!({
                    "jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": "view-call"}
                })
                .to_string();
                view.send_to_host(&cx, cancelled.clone()).await.unwrap();
                let result = pending.await;
                if failures == 0 {
                    result.unwrap();
                } else {
                    let expected = ["forwarding", "first", "second", "outer"]
                        [failures.trailing_zeros() as usize];
                    assert!(matches!(
                        result,
                        Err(McpAppsHostError::Core(error)) if error.message == expected
                    ));
                }
                assert_eq!(
                    events.lock().unwrap().as_slice(),
                    ["forwarding", "first", "second", "outer"],
                    "one failed observer must not suppress any later owner"
                );
                assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));

                // A repeated control has no live correlation and cannot repeat
                // bookkeeping, even if every previous hook failed.
                view.send_to_host(&cx, cancelled).await.unwrap();
                assert!(matches!(
                    host.process_next(&cx).await,
                    Err(McpAppsHostError::Bridge(
                        McpAppsBridgeError::UnknownCorrelation
                    ))
                ));
                assert_eq!(events.lock().unwrap().len(), 4);
                assert_eq!(
                    stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "view-call",
                        "ping",
                        json!({})
                    )
                    .await["result"],
                    json!({}),
                    "the retired View ID is reusable and has no late response"
                );

                // A failure in this direction cannot retire retained Host
                // responses or make the otherwise healthy View unusable.
                assert!(host.take_host_response(&sibling).is_some());
                let follow_up = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc": "2.0", "id": follow_up, "result": {}}).to_string(),
                )
                .await
                .unwrap();
                host.process_next(&cx).await.unwrap();
                assert!(host.take_host_response(&follow_up).is_some());
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            }
        });
    }

    #[test]
    fn composed_wire_effects_preserve_pending_host_request_and_lifecycle() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, false).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            let pending = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = host.with_effects(ComposedEffects {
                allow: true,
                events: Arc::clone(&events),
            });
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            assert_eq!(host.view_tools().count(), 1);
            assert!(host.take_host_response(&pending).is_none());
            assert!(matches!(
                tool_wire_reply(&mut host, &mut view, &cx, &pending, json!({})).await,
                McpAppsHostRequestOutcome::Ping
            ));
            let called = host
                .send_host_request(&cx, view_tool_call(json!(3)), None)
                .await
                .unwrap();
            assert_ne!(
                pending, called,
                "composing effects must not reset the Host ID allocator"
            );
            let _ = view.receive_from_host(&cx).await.unwrap();
            assert!(matches!(
                tool_wire_reply(
                    &mut host,
                    &mut view,
                    &cx,
                    &called,
                    json!({"content": [], "structuredContent": {"accepted": 3}})
                )
                .await,
                McpAppsHostRequestOutcome::ToolCall(_)
            ));
            assert_eq!(
                *events.lock().unwrap(),
                vec![json!({"approved": "view_counter"})]
            );
            host.begin_teardown(&cx).await.unwrap();
            let teardown: Value =
                serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
            let mut host = host.with_effects(());
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closing);
            assert_eq!(host.view_tools().count(), 0);
            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0", "id": teardown["id"], "result": {}
                })
                .to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
            let mut host = host.with_effects(ComposedEffects {
                allow: true,
                events,
            });
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
            assert!(
                host.send_host_request(&cx, view_tool_call(json!(3)), None)
                    .await
                    .is_err()
            );
        });
    }

    struct AcceptTeardown(bool);
    impl McpAppsHostPolicy for AcceptTeardown {
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public host-policy trait requires an async override"
        )]
        async fn approve_view_teardown(&mut self) -> bool {
            self.0
        }
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public host-policy trait requires an async override"
        )]
        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _request: McpAppsViewRequest,
        ) -> Result<McpAppsHostResponse, McpAppsHostError> {
            Ok(McpAppsHostResponse::Ping)
        }
    }

    struct FailingTransport;
    impl McpAppsBridgeTransport for FailingTransport {
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public bridge-transport trait requires an async override"
        )]
        async fn send_to_view(
            &mut self,
            _cx: &Cx,
            _message: McpAppsHostToView,
        ) -> Result<(), McpAppsHostError> {
            Err(McpAppsHostError::Transport("planted send failure".into()))
        }
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public bridge-transport trait requires an async override"
        )]
        async fn receive_from_view(
            &mut self,
            _cx: &Cx,
        ) -> Result<McpAppsViewToHost, McpAppsHostError> {
            Err(McpAppsHostError::Transport("not used".into()))
        }
    }

    fn configuration() -> McpAppsHostConfiguration {
        McpAppsHostConfiguration {
            host_info: McpAppsBridgeImplementation {
                name: "headless-host".into(),
                version: "1".into(),
            },
            host_capabilities: McpAppsHostCapabilities {
                open_links: true,
                download_file: true,
                update_model_context: true,
                message: true,
            },
            host_context: McpAppsHostContext::default(),
        }
    }
    fn app() -> McpAppsBridgeImplementation {
        McpAppsBridgeImplementation {
            name: "view".into(),
            version: "1".into(),
        }
    }
    fn request_id(value: u64) -> McpAppsBridgeRequestId {
        McpAppsBridgeRequestId::new(value).unwrap()
    }
    fn activation_proof() -> McpAppsActivationProof {
        let mut registry = ExtensionDescriptorRegistry::new();
        let id = register_official_mcp_apps_extension(&mut registry).unwrap();
        registry.freeze().unwrap();
        let client = ClientExtensionDiscovery {
            extensions: BTreeMap::from([(
                id.clone(),
                ExtensionSettings::new(json!({
                    "mimeTypes": [fastmcp_protocol::MCP_APPS_HTML_MIME_TYPE]
                }))
                .unwrap(),
            )]),
        };
        let server = ServerExtensionDiscovery {
            extensions: BTreeMap::from([(id.clone(), official_mcp_apps_empty_server_settings())]),
        };
        let mut local = ExtensionLocalEnablement::default();
        local.enable(id);
        let mut resolver = official_mcp_apps_negotiation_resolver();
        let receipt = registry
            .negotiate(
                fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026,
                &local,
                &client,
                &server,
                &mut resolver,
            )
            .unwrap()
            .mcp_apps_activation_receipt(&registry);
        McpAppsActivationProof::from_activation_receipt(receipt.as_ref()).unwrap()
    }

    fn final_tools_call_result(result: Value) -> CoreResult {
        let params = json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": FINAL_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            },
            "name": "bridge-test"
        });
        let request = CoreRequest::decode(ProtocolEra::Modern2026, "tools/call", Some(&params))
            .expect("final tools/call request admits its selected result algebra");
        request
            .decode_result(
                &serde_json::to_string(&result).expect("selected result serializes for decoding"),
            )
            .expect("selected final tools/call result decodes")
    }

    fn final_resources_read_result(result: Value) -> CoreResult {
        let params = json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": FINAL_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            },
            "uri": "file:///bridge-test"
        });
        let request = CoreRequest::decode(ProtocolEra::Modern2026, "resources/read", Some(&params))
            .expect("final resources/read request admits its selected result algebra");
        request
            .decode_result(
                &serde_json::to_string(&result).expect("selected result serializes for decoding"),
            )
            .expect("selected final resources/read result decodes")
    }

    #[test]
    fn apps_reused_complete_tool_result_remains_bridgeable() {
        let result = final_tools_call_result(json!({
            "resultType": "complete",
            "content": [{"type": "text", "text": "ready"}]
        }));

        assert_eq!(
            project_reused_core_result(McpAppsRoutedMethod::ToolsCall, result)
                .expect("ordinary complete result remains bridgeable"),
            json!({"content": [{"type": "text", "text": "ready"}]}),
        );
    }

    #[test]
    fn apps_reused_task_result_is_rejected_without_apps_serialization() {
        let result = final_tools_call_result(json!({
            "resultType": "task",
            "taskId": "task-bridge",
            "status": "working",
            "createdAt": "2026-07-28T12:00:00.000Z",
            "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
            "ttlMs": null
        }));

        let error = project_reused_core_result(McpAppsRoutedMethod::ToolsCall, result)
            .expect_err("a task result must not form an Apps response");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(
            error.message,
            "MCP Apps bridge does not support Tasks or input-required results"
        );
    }

    #[test]
    fn apps_reused_input_required_result_is_rejected_without_apps_serialization() {
        let result = final_tools_call_result(json!({
            "resultType": "input_required",
            "requestState": "resume-bridge"
        }));

        let error = project_reused_core_result(McpAppsRoutedMethod::ToolsCall, result)
            .expect_err("an input-required result must not form an Apps response");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(
            error.message,
            "MCP Apps bridge does not support Tasks or input-required results"
        );
    }

    #[test]
    fn apps_reused_resource_input_required_result_is_rejected_without_apps_serialization() {
        let result = final_resources_read_result(json!({
            "resultType": "input_required",
            "requestState": "resume-bridge"
        }));

        let error = project_reused_core_result(McpAppsRoutedMethod::ResourcesRead, result)
            .expect_err("an input-required resource result must not form an Apps response");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(
            error.message,
            "MCP Apps bridge does not support Tasks or input-required results"
        );
    }

    #[test]
    fn headless_host_routes_every_apps_message_without_a_renderer() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_pair(64);
            let mut host = McpAppsHost::new_negotiated(
                transport,
                configuration(),
                AcceptTeardown(false),
                activation_proof(),
            );
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Request {
                    id: request_id(1),
                    request: McpAppsViewRequest::Initialize(McpAppsInitializeParams {
                        app_info: app(),
                        app_capabilities: McpAppsViewCapabilities::default(),
                        protocol_version: MCP_APPS_HOST_VIEW_PROTOCOL_VERSION.into(),
                    }),
                },
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(matches!(
                view.receive_from_host(&cx).await.unwrap(),
                McpAppsHostToView::Response {
                    response: McpAppsHostResponse::Initialize(_),
                    ..
                }
            ));
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Notification(McpAppsViewNotification::Initialized),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(host.lifecycle().permits_application_traffic());

            let result = McpAppsToolResult::try_new(Vec::new(), false, None).unwrap();
            for notification in [
                McpAppsHostNotification::ToolInputPartial { arguments: None },
                McpAppsHostNotification::ToolInput { arguments: None },
                McpAppsHostNotification::ToolResult(result),
                McpAppsHostNotification::ToolCancelled { reason: None },
                McpAppsHostNotification::HostContextChanged(McpAppsHostContext::default()),
                McpAppsHostNotification::ToolsListChanged,
                McpAppsHostNotification::ResourcesListChanged,
                McpAppsHostNotification::PromptsListChanged,
                McpAppsHostNotification::Progress(McpAppsProgressNotification {
                    progress_token: json!(1),
                    progress: 1.0,
                    total: None,
                }),
                McpAppsHostNotification::Cancelled(
                    fastmcp_protocol::McpAppsCancelledNotification::default(),
                ),
            ] {
                host.send_notification(&cx, notification).await.unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
            }

            let requests = vec![
                McpAppsViewRequest::OpenLink(McpAppsOpenLinkParams {
                    url: "https://example.test".into(),
                }),
                McpAppsViewRequest::DownloadFile(McpAppsDownloadFileParams {
                    contents: Vec::new(),
                }),
                McpAppsViewRequest::Message(McpAppsMessageParams {
                    role: McpAppsMessageRole::User,
                    content: Vec::new(),
                }),
                McpAppsViewRequest::UpdateModelContext(McpAppsUpdateModelContextParams::default()),
                McpAppsViewRequest::RequestDisplayMode(McpAppsDisplayModeParams {
                    mode: fastmcp_protocol::McpAppsDisplayMode::Inline,
                }),
                McpAppsViewRequest::CallTool(McpAppsToolCallParams {
                    name: "view-tool".into(),
                    arguments: None,
                }),
                McpAppsViewRequest::ResourceRead(fastmcp_protocol::McpAppsResourceReadParams {
                    uri: fastmcp_protocol::common_types::AbsoluteUri::parse("ui://view/resource")
                        .unwrap(),
                }),
                McpAppsViewRequest::ResourcesList(fastmcp_protocol::McpAppsListParams::default()),
                McpAppsViewRequest::ResourceTemplatesList(
                    fastmcp_protocol::McpAppsListParams::default(),
                ),
                McpAppsViewRequest::PromptsList(fastmcp_protocol::McpAppsListParams::default()),
                McpAppsViewRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
            ];
            for (index, request) in requests.into_iter().enumerate() {
                view.send_to_host(
                    &cx,
                    McpAppsViewToHost::Request {
                        id: request_id((index + 2) as u64),
                        request,
                    },
                )
                .await
                .unwrap();
                host.process_next(&cx).await.unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
            }
            for notification in [
                McpAppsViewNotification::SizeChanged {
                    width: Some(1.0),
                    height: Some(1.0),
                },
                McpAppsViewNotification::ToolsListChanged,
                McpAppsViewNotification::LogMessage(
                    fastmcp_protocol::McpAppsLogMessageNotification {
                        level: "info".into(),
                        data: json!({}),
                        logger: None,
                    },
                ),
                McpAppsViewNotification::Progress(McpAppsProgressNotification {
                    progress_token: json!(0),
                    progress: 0.0,
                    total: None,
                }),
                McpAppsViewNotification::Cancelled(
                    fastmcp_protocol::McpAppsCancelledNotification::default(),
                ),
            ] {
                view.send_to_host(&cx, McpAppsViewToHost::Notification(notification))
                    .await
                    .unwrap();
                host.process_next(&cx).await.unwrap();
            }
        });
    }

    #[test]
    fn teardown_is_graceful_in_both_directions_and_pre_active_host_send_is_rejected() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_pair(8);
            let mut host = McpAppsHost::new_negotiated(
                transport,
                configuration(),
                AcceptTeardown(false),
                activation_proof(),
            );
            assert!(matches!(
                host.send_notification(&cx, McpAppsHostNotification::ToolsListChanged)
                    .await,
                Err(McpAppsHostError::NotActive(_))
            ));
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Request {
                    id: request_id(1),
                    request: McpAppsViewRequest::Ping(
                        fastmcp_protocol::McpAppsPingParams::default(),
                    ),
                },
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(matches!(
                view.receive_from_host(&cx).await.unwrap(),
                McpAppsHostToView::Response {
                    response: McpAppsHostResponse::Ping,
                    ..
                }
            ));
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Request {
                    id: request_id(2),
                    request: McpAppsViewRequest::Initialize(McpAppsInitializeParams {
                        app_info: app(),
                        app_capabilities: McpAppsViewCapabilities::default(),
                        protocol_version: MCP_APPS_HOST_VIEW_PROTOCOL_VERSION.into(),
                    }),
                },
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Notification(McpAppsViewNotification::Initialized),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            host.begin_teardown(&cx, Some("host close".into()))
                .await
                .unwrap();
            let McpAppsHostToView::Request { id, .. } = view.receive_from_host(&cx).await.unwrap()
            else {
                panic!("expected teardown request")
            };
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Response {
                    id,
                    response: McpAppsViewResponse,
                },
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.lifecycle(), McpAppsViewLifecycle::Closed);

            let (transport, mut view) = mcp_apps_in_memory_pair(8);
            let mut host = McpAppsHost::new_negotiated(
                transport,
                configuration(),
                AcceptTeardown(true),
                activation_proof(),
            );
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Request {
                    id: request_id(3),
                    request: McpAppsViewRequest::Initialize(McpAppsInitializeParams {
                        app_info: app(),
                        app_capabilities: McpAppsViewCapabilities::default(),
                        protocol_version: MCP_APPS_HOST_VIEW_PROTOCOL_VERSION.into(),
                    }),
                },
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Notification(McpAppsViewNotification::Initialized),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Notification(McpAppsViewNotification::RequestTeardown),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(matches!(
                view.receive_from_host(&cx).await.unwrap(),
                McpAppsHostToView::Request {
                    request: McpAppsHostRequest::ResourceTeardown(_),
                    ..
                }
            ));
        });
    }

    #[test]
    fn planted_teardown_send_failure_restores_the_exact_active_state() {
        block_on(async {
            let cx = Cx::for_testing();
            let mut host = McpAppsHost::new_negotiated(
                FailingTransport,
                configuration(),
                AcceptTeardown(false),
                activation_proof(),
            );
            host.lifecycle = McpAppsViewLifecycle::Active;
            assert!(
                host.begin_teardown(&cx, Some("close".into()))
                    .await
                    .is_err()
            );
            assert_eq!(host.lifecycle(), McpAppsViewLifecycle::Active);
            assert!(host.pending_host_requests.is_empty());
            assert_eq!(host.next_request_id, 1);
        });
    }

    #[test]
    fn one_variable_wrong_apps_protocol_version_is_rejected_before_lifecycle_exposure() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_pair(4);
            let mut host = McpAppsHost::new_negotiated(
                transport,
                configuration(),
                AcceptTeardown(false),
                activation_proof(),
            );
            view.send_to_host(
                &cx,
                McpAppsViewToHost::Request {
                    id: request_id(99),
                    request: McpAppsViewRequest::Initialize(McpAppsInitializeParams {
                        app_info: app(),
                        app_capabilities: McpAppsViewCapabilities::default(),
                        protocol_version: "wrong-version".into(),
                    }),
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                host.process_next(&cx).await,
                Err(McpAppsHostError::UnsupportedAppsProtocolVersion(_))
            ));
            assert_eq!(host.lifecycle(), McpAppsViewLifecycle::New);
            assert!(host.live_view_requests.is_empty());
        });
    }

    struct WirePolicy;

    struct ViewToolPolicy {
        allow: bool,
        approvals: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[allow(
        clippy::unused_async_trait_impl,
        reason = "immediate bounded policy decisions implement async embedder hooks"
    )]
    impl McpAppsWireHostPolicy for ViewToolPolicy {
        async fn approve_view_tool_call(
            &mut self,
            _cx: &Cx,
            tool: &McpAppsViewTool,
            params: &fastmcp_protocol::McpAppsToolCallParams,
        ) -> Result<(), McpAppsHostError> {
            assert_eq!(tool.descriptor().name, params.name);
            self.approvals
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.allow {
                Ok(())
            } else {
                Err(wire_policy_denied())
            }
        }

        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            _method: McpAppsRoutedMethod,
            _params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            std::future::pending().await
        }
    }

    fn view_tool_descriptor(name: &str) -> Value {
        json!({
            "name": name,
            "inputSchema": {"type": "object", "properties": {"count": {"type": "integer", "minimum": 1}}, "required": ["count"]},
            "outputSchema": {"type": "object", "properties": {"accepted": {"type": "integer", "minimum": 1}}, "required": ["accepted"]},
            "annotations": {"readOnlyHint": true},
            "_meta": {"untrusted": "View hint"}
        })
    }

    fn view_tool_call(count: Value) -> McpAppsHostRequest {
        McpAppsHostRequest::CallTool(
            serde_json::from_value(json!({
                "name": "view_counter", "arguments": {"count": count}
            }))
            .unwrap(),
        )
    }

    async fn tool_wire_host(
        cx: &Cx,
        allow: bool,
    ) -> (
        McpAppsWireHost<McpAppsInMemoryWireHostTransport, ViewToolPolicy>,
        McpAppsInMemoryWireViewTransport,
    ) {
        let (transport, mut view) = mcp_apps_in_memory_wire_pair(128);
        let mut host = McpAppsWireHost::new_negotiated(
            transport,
            wire_configuration(),
            ViewToolPolicy {
                allow,
                approvals: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
            activation_proof(),
        );
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "id": "initialize", "method": "ui/initialize",
                "params": {"appInfo": {"name": "view", "version": "1"},
                    "appCapabilities": {"tools": {"listChanged": true}},
                    "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION}
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        let _ = view.receive_from_host(cx).await.unwrap();
        view.send_to_host(
            cx,
            json!({"jsonrpc":"2.0","method":"ui/notifications/initialized"}).to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        (host, view)
    }

    async fn tool_wire_reply<P: McpAppsWireHostPolicy>(
        host: &mut McpAppsWireHost<McpAppsInMemoryWireHostTransport, P>,
        view: &mut McpAppsInMemoryWireViewTransport,
        cx: &Cx,
        id: &McpAppsJsonRpcRequestId,
        result: Value,
    ) -> McpAppsHostRequestOutcome {
        view.send_to_host(
            cx,
            json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        host.take_host_response(id)
            .expect("one correlated terminal outcome")
            .outcome
    }

    async fn install_view_tool_catalog<P: McpAppsWireHostPolicy>(
        host: &mut McpAppsWireHost<McpAppsInMemoryWireHostTransport, P>,
        view: &mut McpAppsInMemoryWireViewTransport,
        cx: &Cx,
    ) {
        let id = host
            .send_host_request(
                cx,
                McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams::default()),
                None,
            )
            .await
            .unwrap();
        let _ = view.receive_from_host(cx).await.unwrap();
        assert!(matches!(
            tool_wire_reply(
                host,
                view,
                cx,
                &id,
                json!({
                    "tools": [view_tool_descriptor("view_counter")]
                })
            )
            .await,
            McpAppsHostRequestOutcome::ToolsList(_)
        ));
        assert_eq!(host.view_tools().count(), 1);
    }

    #[test]
    fn closed_wire_view_tools_enforce_policy_arguments_and_deliver_correlated_output() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            assert!(
                host.send_host_request(&cx, view_tool_call(json!(0)), None)
                    .await
                    .is_err()
            );
            assert_eq!(
                host.policy
                    .approvals
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert!(host.host_requests.is_empty());
            let id = host
                .send_host_request(&cx, view_tool_call(json!(3)), None)
                .await
                .unwrap();
            let sent: Value =
                serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
            assert_eq!(sent["id"], serde_json::to_value(&id).unwrap());
            assert_eq!(
                sent["params"],
                json!({"name":"view_counter","arguments":{"count":3}})
            );
            let McpAppsHostRequestOutcome::ToolCall(result) = tool_wire_reply(
                &mut host, &mut view, &cx, &id,
                json!({"content":[{"type":"text","text":"accepted three"}],"structuredContent":{"accepted":3}}),
            ).await else { panic!("validated tool result expected"); };
            assert_eq!(result.structured_content.unwrap()["accepted"], 3);
            assert_eq!(result.is_error, None);
            assert!(host.take_host_response(&id).is_none());
            host.policy.allow = false;
            assert!(
                host.send_host_request(&cx, view_tool_call(json!(3)), None)
                    .await
                    .is_err()
            );
            assert!(host.host_requests.is_empty());
            assert_eq!(
                host.policy
                    .approvals
                    .load(std::sync::atomic::Ordering::SeqCst),
                2
            );
            assert_eq!(host.view_tools().count(), 1);
        });
    }

    #[test]
    fn closed_wire_view_catalog_rejects_invalid_schemas_without_partial_exposure() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            for (path, bad) in [
                (
                    "inputSchema",
                    json!({"type":"object","minimum":"not-a-number"}),
                ),
                (
                    "inputSchema",
                    json!({"type":"object","$ref":"#/$defs/missing"}),
                ),
                ("outputSchema", json!({"type":"array"})),
                ("execution", json!({"taskSupport":"optional"})),
                ("annotations", json!({"readOnlyHint":null})),
            ] {
                let mut malformed = view_tool_descriptor("new_tool");
                malformed[path] = bad;
                let id = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(
                            fastmcp_protocol::McpAppsListParams::default(),
                        ),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                assert!(matches!(
                    tool_wire_reply(
                        &mut host,
                        &mut view,
                        &cx,
                        &id,
                        json!({"tools":[view_tool_descriptor("valid_first"), malformed]})
                    )
                    .await,
                    McpAppsHostRequestOutcome::InvalidResponse
                ));
                assert_eq!(
                    host.view_tools()
                        .map(|tool| tool.descriptor().name.as_str())
                        .collect::<Vec<_>>(),
                    ["view_counter"]
                );
                assert!(host.host_requests.is_empty());
                assert!(host.staged_view_tools.is_none());
            }
        });
    }

    #[test]
    fn closed_wire_view_tool_output_errors_retire_only_the_exact_request() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            for invalid in [
                json!({"content":[]}),
                json!({"content":[],"structuredContent":{"accepted":0}}),
                json!({"content":[],"structuredContent":null}),
                json!({"content":[],"structuredContent":{"accepted":1},"isError":null}),
                json!({"content":[],"structuredContent":{"accepted":1},"resultType":"complete"}),
                json!({"content":[],"structuredContent":{"accepted":1},"_meta":{}}),
            ] {
                let a = host
                    .send_host_request(&cx, view_tool_call(json!(1)), None)
                    .await
                    .unwrap();
                let b = host
                    .send_host_request(&cx, view_tool_call(json!(2)), None)
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                assert!(matches!(
                    tool_wire_reply(&mut host, &mut view, &cx, &a, invalid).await,
                    McpAppsHostRequestOutcome::InvalidResponse
                ));
                assert!(host.take_host_response(&b).is_none());
                assert!(matches!(tool_wire_reply(&mut host, &mut view, &cx, &b,
                    json!({"content":[],"isError":true})).await, McpAppsHostRequestOutcome::ToolCall(result) if result.is_error()));
            }
            let id = host
                .send_host_request(&cx, view_tool_call(json!(1)), None)
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"View refusal"}})
                    .to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(
                matches!(host.take_host_response(&id).unwrap().outcome, McpAppsHostRequestOutcome::PeerError(error) if error.code == -32601)
            );
            assert!(host.host_requests.is_empty());
        });
    }

    #[test]
    fn closed_wire_view_tools_page_chain_is_atomic_bound_and_expires_as_one_unit() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            for expire in [false, true] {
                let first = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(
                            fastmcp_protocol::McpAppsListParams::default(),
                        ),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                assert!(matches!(
                    tool_wire_reply(
                        &mut host,
                        &mut view,
                        &cx,
                        &first,
                        json!({"tools":[view_tool_descriptor("first")],"nextCursor":"page-two"})
                    )
                    .await,
                    McpAppsHostRequestOutcome::ToolsList(_)
                ));
                let old = host
                    .view_tools()
                    .map(|tool| tool.descriptor().name.clone())
                    .collect::<Vec<_>>();
                assert!(
                    host.send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams {
                            cursor: Some("wrong-page".into())
                        }),
                        None
                    )
                    .await
                    .is_err()
                );
                let second = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams {
                            cursor: Some("page-two".into()),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                if expire {
                    host.staged_view_tools.as_mut().unwrap().deadline.absolute = Time::ZERO;
                    host.process_next(&cx).await.unwrap();
                    assert!(matches!(
                        host.take_host_response(&second).unwrap().outcome,
                        McpAppsHostRequestOutcome::DeadlineExceeded
                    ));
                    assert!(host.staged_view_tools.is_none());
                    view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":second,"result":{"tools":[view_tool_descriptor("suffix_only")]}}).to_string()).await.unwrap();
                    assert!(host.process_next(&cx).await.is_err());
                    assert_eq!(
                        host.view_tools()
                            .map(|tool| tool.descriptor().name.clone())
                            .collect::<Vec<_>>(),
                        old
                    );
                } else {
                    assert!(matches!(
                        tool_wire_reply(
                            &mut host,
                            &mut view,
                            &cx,
                            &second,
                            json!({"tools":[view_tool_descriptor("second")]})
                        )
                        .await,
                        McpAppsHostRequestOutcome::ToolsList(_)
                    ));
                    assert_eq!(
                        host.view_tools()
                            .map(|tool| tool.descriptor().name.as_str())
                            .collect::<Vec<_>>(),
                        ["first", "second"]
                    );
                }
            }
        });
    }

    #[test]
    fn closed_wire_view_tools_empty_repeated_and_cyclic_cursors_preserve_atomic_catalog() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            let cursors = [
                Some(""),
                Some(" \tresume\n "),
                Some(" \tresume\n "),
                Some(""),
                None,
            ];
            let mut previous = None;
            for (page, next_cursor) in cursors.into_iter().enumerate() {
                let id = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams {
                            cursor: previous.map(str::to_owned),
                        }),
                        None,
                    )
                    .await
                    .expect("the currently issued cursor is valid even when empty or repeated");
                let request: Value =
                    serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                assert_eq!(
                    request["params"].get("cursor"),
                    previous.map(Value::from).as_ref(),
                    "the Host forwards the exact issued token"
                );
                let mut result = json!({"tools": match page {
                    0 => vec![view_tool_descriptor("first")],
                    4 => vec![view_tool_descriptor("last")],
                    _ => Vec::new(),
                }});
                if let Some(cursor) = next_cursor {
                    result["nextCursor"] = Value::from(cursor);
                }
                let outcome = tool_wire_reply(&mut host, &mut view, &cx, &id, result).await;
                let McpAppsHostRequestOutcome::ToolsList(result) = outcome else {
                    panic!("valid opaque pagination must return a tools page");
                };
                assert_eq!(result.next_cursor.as_deref(), next_cursor);
                assert!(host.host_requests.is_empty());
                if next_cursor.is_some() {
                    assert_eq!(host.staged_view_tools.as_ref().unwrap().pages, page + 1);
                    assert_eq!(
                        host.view_tools()
                            .map(|tool| tool.descriptor().name.as_str())
                            .collect::<Vec<_>>(),
                        ["view_counter"],
                        "no partial page replaces the current callable catalog"
                    );
                    assert!(
                        host.send_host_request(
                            &cx,
                            McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams {
                                cursor: Some("unissued-token".to_owned()),
                            }),
                            None,
                        )
                        .await
                        .is_err(),
                        "accepting repeated tokens does not authorize unissued tokens"
                    );
                    assert_eq!(host.staged_view_tools.as_ref().unwrap().pages, page + 1);
                }
                previous = next_cursor;
            }
            assert!(host.staged_view_tools.is_none());
            assert_eq!(
                host.view_tools()
                    .map(|tool| tool.descriptor().name.as_str())
                    .collect::<Vec<_>>(),
                ["first", "last"]
            );
        });
    }

    #[test]
    fn closed_wire_view_tools_repeated_cursor_page_limit_accepts_terminal_boundary() {
        block_on(async {
            let cx = Cx::for_testing();
            for terminal_at_limit in [true, false] {
                let (mut host, mut view) = tool_wire_host(&cx, true).await;
                install_view_tool_catalog(&mut host, &mut view, &cx).await;
                let mut received = 0;
                for page in 0..64 {
                    let id = host
                        .send_host_request(
                            &cx,
                            McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams {
                                cursor: (page > 0).then(String::new),
                            }),
                            None,
                        )
                        .await
                        .unwrap();
                    let request: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    received += 1;
                    assert_eq!(
                        request["params"].get("cursor"),
                        (page > 0).then(|| json!("")).as_ref()
                    );
                    let mut result = json!({"tools": if page == 0 {
                        vec![view_tool_descriptor("replacement")]
                    } else {
                        Vec::new()
                    }});
                    if page < 63 || !terminal_at_limit {
                        result["nextCursor"] = json!("");
                    }
                    let outcome = tool_wire_reply(&mut host, &mut view, &cx, &id, result).await;
                    if page == 63 && !terminal_at_limit {
                        assert!(matches!(
                            outcome,
                            McpAppsHostRequestOutcome::InvalidResponse
                        ));
                    } else {
                        assert!(matches!(outcome, McpAppsHostRequestOutcome::ToolsList(_)));
                    }
                    assert!(host.host_requests.is_empty());
                    if page < 63 {
                        assert_eq!(host.staged_view_tools.as_ref().unwrap().pages, page + 1);
                        assert_eq!(
                            host.view_tools()
                                .map(|tool| tool.descriptor().name.as_str())
                                .collect::<Vec<_>>(),
                            ["view_counter"]
                        );
                    }
                }
                assert_eq!(
                    received, 64,
                    "the bound counts pages independently of token values"
                );
                assert!(host.staged_view_tools.is_none());
                assert_eq!(
                    host.view_tools()
                        .map(|tool| tool.descriptor().name.as_str())
                        .collect::<Vec<_>>(),
                    [if terminal_at_limit {
                        "replacement"
                    } else {
                        "view_counter"
                    }],
                    "only an absent terminal cursor permits atomic catalog replacement"
                );
                assert!(
                    host.send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams {
                            cursor: Some(String::new()),
                        }),
                        None,
                    )
                    .await
                    .is_err(),
                    "neither a completed chain nor an exhausted chain admits a 65th page"
                );
                assert!(host.host_requests.is_empty());
            }
        });
    }

    #[test]
    fn closed_wire_view_tools_cursor_type_and_size_refusals_preserve_catalog() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            for cursor in [
                Value::Null,
                json!(false),
                json!(1),
                json!("x".repeat(4 * 1024 + 1)),
            ] {
                let id = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::ToolsList(
                            fastmcp_protocol::McpAppsListParams::default(),
                        ),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                assert!(matches!(
                    tool_wire_reply(
                        &mut host,
                        &mut view,
                        &cx,
                        &id,
                        json!({"tools":[view_tool_descriptor("replacement")],"nextCursor":cursor}),
                    )
                    .await,
                    McpAppsHostRequestOutcome::InvalidResponse
                ));
                assert!(host.host_requests.is_empty());
                assert!(host.staged_view_tools.is_none());
                assert_eq!(
                    host.view_tools()
                        .map(|tool| tool.descriptor().name.as_str())
                        .collect::<Vec<_>>(),
                    ["view_counter"]
                );
            }
        });
    }

    #[test]
    fn closed_wire_view_tools_reject_javascript_value_changes_before_approval() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            for source in [
                "9007199254740993",
                "9007199254740992",
                "1.0000000000000001",
                "1e9999",
                "-0.0",
            ] {
                let value = serde_json::from_str(source).unwrap();
                assert!(
                    host.send_host_request(&cx, view_tool_call(value), None)
                        .await
                        .is_err(),
                    "{source}"
                );
                assert!(host.host_requests.is_empty());
            }
            assert_eq!(
                host.policy
                    .approvals
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert!(
                admit_view_numbers(
                    &serde_json::from_str::<Value>("[0.1,1.0,1e0,9007199254740991]").unwrap()
                )
                .is_ok()
            );
            let id = host
                .send_host_request(&cx, view_tool_call(json!(9007199254740991u64)), None)
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            assert!(matches!(
                tool_wire_reply(
                    &mut host,
                    &mut view,
                    &cx,
                    &id,
                    json!({"content":[],"structuredContent":{"accepted":9007199254740991u64}})
                )
                .await,
                McpAppsHostRequestOutcome::ToolCall(_)
            ));
        });
    }

    #[test]
    fn closed_wire_host_results_are_received_while_new_view_work_is_deferred() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            let a = host
                .send_host_request(&cx, view_tool_call(json!(1)), None)
                .await
                .unwrap();
            let b = host
                .send_host_request(&cx, view_tool_call(json!(2)), None)
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            // This policy deliberately never returns. Admitting it now would
            // prevent either already-issued Host request from receiving results.
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":"other-direction","method":"tools/call","params":{"name":"server_tool"}}).to_string()).await.unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.deferred_view_frames.len(), 1);
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":b,"result":{"content":[],"structuredContent":{"accepted":2}}}).to_string()).await.unwrap();
            let response = host.wait_for_host_response(&cx, &b).await.unwrap();
            assert_eq!(response.request_id, b);
            assert!(matches!(
                response.outcome,
                McpAppsHostRequestOutcome::ToolCall(_)
            ));
            assert_eq!(host.deferred_view_frames.len(), 1);
            assert!(matches!(
                tool_wire_reply(
                    &mut host,
                    &mut view,
                    &cx,
                    &a,
                    json!({"content":[],"structuredContent":{"accepted":1}})
                )
                .await,
                McpAppsHostRequestOutcome::ToolCall(_)
            ));
            assert_eq!(host.deferred_view_frames.len(), 1);
        });
    }

    #[test]
    fn closed_wire_deferred_view_request_cancellation_prevents_later_dispatch() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            let id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            let queued = json!({"jsonrpc":"2.0","id":"queued","method":"tools/call","params":{"name":"server_tool"}}).to_string();
            view.send_to_host(&cx, queued.clone()).await.unwrap();
            host.process_next(&cx).await.unwrap();
            view.send_to_host(&cx, queued).await.unwrap();
            assert!(matches!(
                host.process_next(&cx).await,
                Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::DuplicateLiveRequest
                ))
            ));
            assert_eq!(host.deferred_view_frames.len(), 1);
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"queued"}}).to_string()).await.unwrap();
            host.process_next(&cx).await.unwrap();
            assert!(host.deferred_view_frames.is_empty());
            assert!(host.deferred_view_requests.is_empty());
            assert!(matches!(
                tool_wire_reply(&mut host, &mut view, &cx, &id, json!({})).await,
                McpAppsHostRequestOutcome::Ping
            ));
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
        });
    }

    #[test]
    fn closed_wire_catalog_change_and_explicit_cancel_retire_only_owned_calls() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            let a = host
                .send_host_request(&cx, view_tool_call(json!(1)), None)
                .await
                .unwrap();
            let b = host
                .send_host_request(&cx, view_tool_call(json!(2)), None)
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            host.send_notification(
                &cx,
                McpAppsHostNotification::Cancelled(
                    fastmcp_protocol::McpAppsCancelledNotification {
                        request_id: Some(
                            McpAppsBridgeRequestId::new(a.as_number().unwrap()).unwrap(),
                        ),
                        reason: None,
                    },
                ),
            )
            .await
            .unwrap();
            let cancel: Value =
                serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
            assert_eq!(
                cancel["params"]["requestId"],
                serde_json::to_value(&a).unwrap()
            );
            assert!(matches!(
                host.take_host_response(&a).unwrap().outcome,
                McpAppsHostRequestOutcome::Cancelled
            ));
            assert!(host.take_host_response(&b).is_none());
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}).to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            let cancel: Value =
                serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
            assert_eq!(
                cancel["params"]["requestId"],
                serde_json::to_value(&b).unwrap()
            );
            assert!(matches!(
                host.take_host_response(&b).unwrap().outcome,
                McpAppsHostRequestOutcome::CatalogChanged
            ));
            assert_eq!(host.view_tools().count(), 0);
            assert!(
                host.send_host_request(&cx, view_tool_call(json!(1)), None)
                    .await
                    .is_err()
            );
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            host.revoke_view_tools(&cx).await.unwrap();
            assert!(
                host.send_host_request(
                    &cx,
                    McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams::default()),
                    None
                )
                .await
                .is_err()
            );
            assert_eq!(host.view_tools().count(), 0);
        });
    }

    #[test]
    fn closed_wire_retained_outcomes_and_catalog_bytes_have_finite_budgets() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            let mut completed = Vec::new();
            for _ in 0..MAX_MCP_APPS_BRIDGE_IN_FLIGHT {
                let id = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                        None,
                    )
                    .await
                    .unwrap();
                let _ = view.receive_from_host(&cx).await.unwrap();
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":id,"result":{}}).to_string(),
                )
                .await
                .unwrap();
                host.process_next(&cx).await.unwrap();
                completed.push(id);
            }
            assert!(matches!(
                host.send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None
                )
                .await,
                Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::TooManyInFlight
                ))
            ));
            assert!(matches!(
                host.take_host_response(&completed[0]).unwrap().outcome,
                McpAppsHostRequestOutcome::Ping
            ));
            let extra = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            assert!(matches!(
                tool_wire_reply(&mut host, &mut view, &cx, &extra, json!({})).await,
                McpAppsHostRequestOutcome::Ping
            ));
            for id in &completed {
                let _ = host.take_host_response(id);
            }
            install_view_tool_catalog(&mut host, &mut view, &cx).await;
            let mut large_a = view_tool_descriptor("large_a");
            large_a["description"] = json!("d".repeat(64 * 1024));
            large_a["inputSchema"]["x-large"] =
                json!(["a".repeat(64 * 1024), "b".repeat(64 * 1024)]);
            let mut large_b = large_a.clone();
            large_b["name"] = json!("large_b");
            let id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::ToolsList(fastmcp_protocol::McpAppsListParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            assert!(matches!(
                tool_wire_reply(
                    &mut host,
                    &mut view,
                    &cx,
                    &id,
                    json!({"tools":[large_a,large_b]})
                )
                .await,
                McpAppsHostRequestOutcome::InvalidResponse
            ));
            assert_eq!(host.view_tools().count(), 1);
            assert!(host.retained_tool_bytes() <= MAX_MCP_APPS_VIEW_TOOL_STATE_BYTES);
        });
    }

    #[test]
    fn closed_wire_host_request_timer_wakes_a_silent_view_on_the_caller_runtime() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            let id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            host.host_requests.get_mut(&id).unwrap().deadline.idle =
                cx.now().saturating_add_nanos(5_000_000);
            let response = host.wait_for_host_response(&cx, &id).await.unwrap();
            assert!(matches!(
                response.outcome,
                McpAppsHostRequestOutcome::DeadlineExceeded
            ));
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            let next = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            assert_ne!(id, next);
            let _ = view.receive_from_host(&cx).await.unwrap();
            assert!(matches!(
                tool_wire_reply(&mut host, &mut view, &cx, &next, json!({})).await,
                McpAppsHostRequestOutcome::Ping
            ));
        });
    }

    #[test]
    fn closed_wire_short_wait_deadline_wakes_without_cancelling_the_live_host_request() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            let id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            let limited = runtime.request_cx_with_budget(
                asupersync::Budget::new().with_deadline(cx.now().saturating_add_nanos(5_000_000)),
            );
            assert!(host.wait_for_host_response(&limited, &id).await.is_err());
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            assert!(host.take_host_response(&id).is_none());
            assert!(matches!(
                tool_wire_reply(&mut host, &mut view, &cx, &id, json!({})).await,
                McpAppsHostRequestOutcome::Ping
            ));
        });
    }

    #[test]
    fn closed_wire_wait_cancellation_and_progress_preserve_original_request_lifetimes() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            let token = McpAppsJsonRpcRequestId::string("request-progress".into()).unwrap();
            let id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    Some(token.clone()),
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            let absolute = host.host_requests[&id].deadline.absolute;
            host.host_requests.get_mut(&id).unwrap().deadline.idle =
                cx.now().saturating_add_nanos(1_000_000_000);
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":token,"progress":1}}).to_string()).await.unwrap();
            host.process_next(&cx).await.unwrap();
            let idle = host.host_requests[&id].deadline.idle;
            for progress in [1, 0] {
                view.send_to_host(&cx, json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":token,"progress":progress}}).to_string()).await.unwrap();
                host.process_next(&cx).await.unwrap();
                assert_eq!(host.host_requests[&id].deadline.idle, idle);
                assert_eq!(host.host_requests[&id].deadline.absolute, absolute);
            }
            let cancelled =
                Cx::for_testing_with_budget(asupersync::Budget::new().with_deadline(Time::ZERO));
            assert!(host.wait_for_host_response(&cancelled, &id).await.is_err());
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            assert!(host.take_host_response(&id).is_none());
            assert!(matches!(
                tool_wire_reply(&mut host, &mut view, &cx, &id, json!({})).await,
                McpAppsHostRequestOutcome::Ping
            ));
        });
    }

    struct PendingWireSend;

    impl McpAppsWireBridgeTransport for PendingWireSend {
        async fn send_to_view(&mut self, _cx: &Cx, _frame: String) -> Result<(), McpAppsHostError> {
            std::future::pending().await
        }
        async fn receive_from_view(&mut self, _cx: &Cx) -> Result<String, McpAppsHostError> {
            std::future::pending().await
        }
    }

    #[test]
    fn closed_wire_abandoned_send_releases_the_unexposed_id_and_fences_the_view() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut host = McpAppsWireHost::new_negotiated(
                PendingWireSend,
                wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            host.admission = active_wire_admission();
            let mut sending = Box::pin(host.send_host_request(
                &cx,
                McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                None,
            ));
            poll_fn(|task| {
                assert!(sending.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(sending);
            assert!(host.host_requests.is_empty());
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
            assert!(
                host.send_notification(&cx, McpAppsHostNotification::ToolsListChanged)
                    .await
                    .is_err()
            );
            assert!(
                host.send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None
                )
                .await
                .is_err()
            );
        });
    }

    #[test]
    fn closed_wire_abandoned_teardown_expires_every_live_call_once() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut host = McpAppsWireHost::new_negotiated(PendingWireSend, wire_configuration(), WirePolicy, activation_proof());
            host.admission = active_wire_admission();
            let id = McpAppsJsonRpcRequestId::host(200).unwrap();
            host.admission.admit_request(McpAppsBridgeDirection::HostToView, id.clone(), McpAppsRoutedMethod::Ping, None).unwrap();
            host.host_requests.insert(id.clone(), WireHostRequest {
                method: McpAppsRoutedMethod::Ping, state: WireHostRequestState::Ping,
                retained_bytes: 0, deadline: WireHostDeadline::new(&cx), last_progress: None,
            });
            let queued = McpAppsJsonRpcRequestId::string("queued-before-close".into()).unwrap();
            host.admission.admit_request(McpAppsBridgeDirection::ViewToHost, queued.clone(), McpAppsRoutedMethod::ToolsCall, None).unwrap();
            host.deferred_view_requests.insert(queued.clone());
            host.deferred_view_frames.push_back(json!({"jsonrpc":"2.0","id":queued,"method":"tools/call","params":{"name":"never-dispatch"}}).to_string());
            let mut closing = Box::pin(host.begin_teardown(&cx));
            poll_fn(|task| { assert!(closing.as_mut().poll(task).is_pending()); Poll::Ready(()) }).await;
            drop(closing);
            host.teardown_request.as_mut().unwrap().1.absolute = Time::ZERO;
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
            assert!(host.deferred_view_frames.is_empty());
            assert!(host.deferred_view_requests.is_empty());
            assert!(matches!(host.take_host_response(&id).unwrap().outcome, McpAppsHostRequestOutcome::ViewClosed));
            assert!(host.take_host_response(&id).is_none());
        });
    }

    #[test]
    fn closed_wire_teardown_discards_queued_work_and_requires_its_exact_response() {
        block_on(async {
            let cx = Cx::for_testing();
            let (mut host, mut view) = tool_wire_host(&cx, true).await;
            let pending = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                )
                .await
                .unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            view.send_to_host(&cx, json!({"jsonrpc":"2.0","id":"queued","method":"tools/call","params":{"name":"never-dispatch"}}).to_string()).await.unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.deferred_view_frames.len(), 1);
            host.begin_teardown(&cx).await.unwrap();
            let closing: Value =
                serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
            assert!(host.deferred_view_frames.is_empty());
            assert!(host.deferred_view_requests.is_empty());
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","id":pending,"result":{}}).to_string(),
            )
            .await
            .unwrap();
            assert!(host.process_next(&cx).await.is_err());
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closing);
            view.send_to_host(
                &cx,
                json!({"jsonrpc":"2.0","id":closing["id"],"result":{}}).to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
            assert!(matches!(
                host.take_host_response(&pending).unwrap().outcome,
                McpAppsHostRequestOutcome::ViewClosed
            ));
        });
    }

    impl McpAppsWireHostPolicy for WirePolicy {
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public wire-host policy trait requires an async override"
        )]
        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            _params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            Ok(if is_server_catalog(method) {
                catalog_page(method, None)
            } else {
                json!({"forwarded": true})
            })
        }
    }

    struct ControlRecordingWirePolicy {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl McpAppsWireHostPolicy for ControlRecordingWirePolicy {
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public wire-host policy trait requires an async override"
        )]
        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            _method: McpAppsRoutedMethod,
            _params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            Ok(json!({"forwarded": true}))
        }

        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public wire-host policy trait requires an async override"
        )]
        async fn progress(
            &mut self,
            request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsProgressControlParams,
        ) -> Result<(), McpAppsHostError> {
            self.events
                .lock()
                .expect("test policy events lock")
                .push(format!("progress:{request_id:?}"));
            Ok(())
        }

        fn cancelled(
            &mut self,
            _cx: &Cx,
            request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            self.events
                .lock()
                .expect("test policy events lock")
                .push(format!("cancelled:{request_id:?}"));
            Ok(())
        }
    }

    struct YieldOnceCancellationWirePolicy {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl McpAppsWireHostPolicy for YieldOnceCancellationWirePolicy {
        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            cancellation: &McpRequestCancellation,
            _method: McpAppsRoutedMethod,
            _params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            let mut yielded = false;
            std::future::poll_fn(move |task| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    task.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
            if cancellation.is_cancel_requested() {
                self.events
                    .lock()
                    .expect("test policy events lock")
                    .push("forward-cancelled".to_owned());
                return Err(McpAppsHostError::Core(McpError::request_cancelled()));
            }
            Ok(json!({"forwarded": true}))
        }

        fn cancelled(
            &mut self,
            _cx: &Cx,
            request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            self.events
                .lock()
                .expect("test policy events lock")
                .push(format!("cancelled:{request_id:?}"));
            Ok(())
        }
    }

    /// Compile- and runtime-coverage policy: its request future never
    /// completes, while cancellation observation remains an immediate hook.
    struct NeverReturnsCancellationWirePolicy {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl McpAppsWireHostPolicy for NeverReturnsCancellationWirePolicy {
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "the public wire-host policy trait requires an async override"
        )]
        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            _method: McpAppsRoutedMethod,
            _params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            std::future::pending::<Result<Value, McpAppsHostError>>().await
        }

        fn cancelled(
            &mut self,
            _cx: &Cx,
            request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            self.events
                .lock()
                .expect("test policy events lock")
                .push(format!("cancelled:{request_id:?}"));
            Ok(())
        }
    }

    fn wire_configuration() -> McpAppsWireHostConfiguration {
        McpAppsWireHostConfiguration {
            host_info: app(),
            host_capabilities: McpAppsPinnedHostCapabilities {
                server_tools: Some(fastmcp_protocol::McpAppsServerToolsCapability::default()),
                server_resources: Some(
                    fastmcp_protocol::McpAppsServerResourcesCapability::default(),
                ),
                ..McpAppsPinnedHostCapabilities::default()
            },
            host_context: McpAppsPinnedHostContext::default(),
        }
    }

    #[derive(Clone, Copy)]
    enum ContextDecision {
        Accept,
        Refuse,
        YieldOnce,
    }

    struct StateRecordingWirePolicy {
        changes: Arc<Mutex<Vec<Value>>>,
        entries: Arc<std::sync::atomic::AtomicUsize>,
        context: ContextDecision,
        display_result: Option<McpAppsDisplayMode>,
        advertised: Option<McpAppsPinnedHostCapabilities>,
    }

    #[allow(
        clippy::unused_async_trait_impl,
        reason = "the public policy callbacks are async even for immediate test decisions"
    )]
    impl McpAppsWireHostPolicy for StateRecordingWirePolicy {
        async fn initialize(
            &mut self,
            _params: &McpAppsPinnedInitializeParams,
            configuration: &McpAppsWireHostConfiguration,
        ) -> McpAppsPinnedInitializeResult {
            let mut response = configuration.initialize_result();
            if let Some(capabilities) = &self.advertised {
                response.host_capabilities = capabilities.clone();
            }
            response
        }

        async fn update_model_context(
            &mut self,
            _cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: &McpAppsUpdateModelContextParams,
        ) -> Result<(), McpAppsHostError> {
            self.entries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.context {
                ContextDecision::Refuse => return Err(wire_policy_denied()),
                ContextDecision::YieldOnce => {
                    let mut yielded = false;
                    std::future::poll_fn(|task| {
                        if yielded {
                            std::task::Poll::Ready(())
                        } else {
                            yielded = true;
                            task.waker().wake_by_ref();
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
                ContextDecision::Accept => {}
            }
            if cancellation.is_cancel_requested() {
                return Err(McpAppsHostError::Core(McpError::request_cancelled()));
            }
            self.changes
                .lock()
                .unwrap()
                .push(json!({"context": params}));
            Ok(())
        }

        async fn request_display_mode(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            params: McpAppsDisplayModeParams,
            current: Option<McpAppsDisplayMode>,
        ) -> Result<McpAppsDisplayModeParams, McpAppsHostError> {
            self.entries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.changes
                .lock()
                .unwrap()
                .push(json!({"requested": params.mode, "current": current}));
            Ok(McpAppsDisplayModeParams {
                mode: self.display_result.unwrap_or(params.mode),
            })
        }

        async fn operation(
            &mut self,
            _method: McpAppsRoutedMethod,
            params: Option<&Value>,
        ) -> Result<Value, McpAppsHostError> {
            self.entries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.changes
                .lock()
                .unwrap()
                .push(json!({"operation": params}));
            Ok(json!({}))
        }

        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            self.entries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.changes
                .lock()
                .unwrap()
                .push(json!({"forwarded": params}));
            Ok(if is_server_catalog(method) {
                catalog_page(method, None)
            } else {
                json!({"forwarded": true})
            })
        }
    }

    fn state_recording_policy() -> StateRecordingWirePolicy {
        StateRecordingWirePolicy {
            changes: Arc::new(Mutex::new(Vec::new())),
            entries: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            context: ContextDecision::Accept,
            display_result: None,
            advertised: None,
        }
    }

    fn stateful_wire_configuration() -> McpAppsWireHostConfiguration {
        McpAppsWireHostConfiguration {
            host_info: app(),
            host_capabilities: serde_json::from_value(json!({
                "updateModelContext": {"text": {}, "image": {}, "structuredContent": {}},
                "message": {"text": {}},
                "openLinks": {}, "downloadFile": {},
                "serverTools": {}, "serverResources": {}
            }))
            .unwrap(),
            host_context: serde_json::from_value(json!({
                "displayMode": "inline", "availableDisplayModes": ["inline", "fullscreen", "pip"],
                "locale": "en-US"
            }))
            .unwrap(),
        }
    }

    async fn activate_stateful_wire_host<T, P>(
        host: &mut McpAppsWireHost<T, P>,
        view: &mut McpAppsInMemoryWireViewTransport,
        cx: &Cx,
        view_modes: Option<Value>,
    ) where
        T: McpAppsWireBridgeTransport,
        P: McpAppsWireHostPolicy,
    {
        let mut capabilities = json!({});
        if let Some(modes) = view_modes {
            capabilities["availableDisplayModes"] = modes;
        }
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "id": "initialize", "method": "ui/initialize",
                "params": {"appInfo": {"name": "view", "version": "1"},
                    "appCapabilities": capabilities,
                    "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION}
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        let response: Value =
            serde_json::from_str(&view.receive_from_host(cx).await.unwrap()).unwrap();
        assert!(response.get("result").is_some(), "{response}");
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "method": "ui/notifications/initialized"
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
    }

    async fn stateful_wire_request<T, P>(
        host: &mut McpAppsWireHost<T, P>,
        view: &mut McpAppsInMemoryWireViewTransport,
        cx: &Cx,
        id: &str,
        method: &str,
        params: Value,
    ) -> Value
    where
        T: McpAppsWireBridgeTransport,
        P: McpAppsWireHostPolicy,
    {
        view.send_to_host(
            cx,
            json!({
                "jsonrpc": "2.0", "id": id, "method": method, "params": params
            })
            .to_string(),
        )
        .await
        .unwrap();
        host.process_next(cx).await.unwrap();
        let response: Value =
            serde_json::from_str(&view.receive_from_host(cx).await.unwrap()).unwrap();
        assert_eq!(response["id"], id);
        response
    }

    const VIEW_OPERATION_IDLE_NANOS: u64 = 60 * 1_000_000_000;

    #[derive(Clone, Copy)]
    enum WireAuthorityBoundary {
        Receive,
        ModelContext,
        CatalogContinuation,
    }

    #[derive(Default)]
    struct WireAuthorityObservations {
        constructed: Vec<bool>,
        polls: Vec<bool>,
        dropped: Vec<bool>,
        commits: usize,
    }

    #[derive(Clone)]
    struct WireAuthorityProbe {
        owner: Cx,
        observations: Arc<Mutex<WireAuthorityObservations>>,
    }

    struct WireAuthorityDrop(WireAuthorityProbe);

    fn attempt_wire_callback_io() -> std::io::Result<()> {
        // TcpSocket's configuration is inert. Its public listen constructor
        // checks ambient I/O authority before creating or binding the socket.
        let socket = asupersync::net::TcpSocket::new_v4()?;
        socket.bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let listener = socket.listen(1)?;
        assert!(listener.local_addr()?.ip().is_loopback());
        Ok(())
    }

    impl Drop for WireAuthorityDrop {
        fn drop(&mut self) {
            let allowed = match attempt_wire_callback_io() {
                Ok(()) => true,
                Err(error) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                    false
                }
            };
            self.0.observations.lock().unwrap().dropped.push(allowed);
        }
    }

    impl WireAuthorityProbe {
        fn new(owner: &Cx) -> Self {
            Self {
                owner: owner.clone(),
                observations: Arc::new(Mutex::new(WireAuthorityObservations::default())),
            }
        }

        async fn before_commit(&self) -> Result<(), McpAppsHostError> {
            let _cleanup = WireAuthorityDrop(self.clone());
            let mut remaining_yields = 2;
            poll_fn(|_| {
                let current = Cx::current().expect("wire callback has its caller context");
                assert_eq!(current.task_id(), self.owner.task_id());
                assert_eq!(current.region_id(), self.owner.region_id());
                assert_eq!(current.budget().deadline, self.owner.budget().deadline);
                assert_eq!(
                    current.timer_driver().is_some(),
                    self.owner.timer_driver().is_some()
                );
                assert_eq!(
                    current.is_cancel_requested(),
                    self.owner.is_cancel_requested()
                );
                let mut observed = self.observations.lock().unwrap();
                observed.polls.push(current.capabilities().io);
                if remaining_yields > 0 {
                    remaining_yields -= 1;
                    return Poll::Pending;
                }
                // Neither a carrier dequeue nor a policy state commit may
                // precede admission at the real runtime I/O constructor.
                if let Err(error) = attempt_wire_callback_io() {
                    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                    assert!(
                        error
                            .get_ref()
                            .and_then(|source| {
                                source.downcast_ref::<asupersync::cx::IoCapabilityDenied>()
                            })
                            .is_some()
                    );
                    return Poll::Ready(Err(wire_policy_denied()));
                }
                observed.commits += 1;
                Poll::Ready(Ok(()))
            })
            .await
        }
    }

    struct AuthorityWireTransport {
        inner: McpAppsInMemoryWireHostTransport,
        receive_probe: Option<WireAuthorityProbe>,
    }

    impl McpAppsWireBridgeTransport for AuthorityWireTransport {
        async fn send_to_view(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
            self.inner.send_to_view(cx, frame).await
        }

        #[allow(
            clippy::manual_async_fn,
            reason = "the synchronous trait-future constructor is the tested authority boundary"
        )]
        fn receive_from_view(
            &mut self,
            cx: &Cx,
        ) -> impl Future<Output = Result<String, McpAppsHostError>> {
            if let Some(probe) = &self.receive_probe {
                let current = Cx::current().unwrap();
                assert_eq!(current.task_id(), probe.owner.task_id());
                let allowed = match attempt_wire_callback_io() {
                    Ok(()) => true,
                    Err(error) => {
                        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                        false
                    }
                };
                probe.observations.lock().unwrap().constructed.push(allowed);
            }
            async move {
                if let Some(probe) = self.receive_probe.take() {
                    probe.before_commit().await?;
                }
                self.inner.receive_from_view(cx).await
            }
        }
    }

    struct AuthorityWirePolicy {
        probe: Option<WireAuthorityProbe>,
    }

    impl McpAppsWireHostPolicy for AuthorityWirePolicy {
        async fn update_model_context(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            _params: &McpAppsUpdateModelContextParams,
        ) -> Result<(), McpAppsHostError> {
            self.probe.as_ref().unwrap().before_commit().await
        }

        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            if params
                .as_ref()
                .is_some_and(|params| params.get("cursor").is_some())
            {
                self.probe.as_ref().unwrap().before_commit().await?;
                Ok(catalog_page(method, None))
            } else {
                Ok(catalog_page(method, Some("upstream-authority-page")))
            }
        }
    }

    async fn authority_wire_host(
        cx: &Cx,
        boundary: WireAuthorityBoundary,
        probe: WireAuthorityProbe,
    ) -> (
        McpAppsWireHost<AuthorityWireTransport, AuthorityWirePolicy>,
        McpAppsInMemoryWireViewTransport,
    ) {
        let (inner, mut view) = mcp_apps_in_memory_wire_pair(8);
        let mut host = McpAppsWireHost::new_negotiated(
            AuthorityWireTransport {
                inner,
                receive_probe: None,
            },
            stateful_wire_configuration(),
            AuthorityWirePolicy { probe: None },
            activation_proof(),
        );
        host.bind_server_catalogs(catalog_binding(), true).unwrap();
        activate_stateful_wire_host(&mut host, &mut view, cx, None).await;
        let (method, params) = match boundary {
            WireAuthorityBoundary::Receive => {
                host.transport.receive_probe = Some(probe);
                ("ping", json!({}))
            }
            WireAuthorityBoundary::ModelContext => {
                host.policy.probe = Some(probe);
                (
                    "ui/update-model-context",
                    json!({"content":[{"type":"text","text":"accepted context"}]}),
                )
            }
            WireAuthorityBoundary::CatalogContinuation => {
                let page = stateful_wire_request(
                    &mut host,
                    &mut view,
                    cx,
                    "first-page",
                    "resources/list",
                    json!({}),
                )
                .await;
                let cursor = page["result"]["nextCursor"].as_str().unwrap();
                host.policy.probe = Some(probe);
                ("resources/list", json!({"cursor":cursor}))
            }
        };
        view.send_to_host(
            cx,
            json!({"jsonrpc":"2.0","id":"authority","method":method,"params":params}).to_string(),
        )
        .await
        .unwrap();
        (host, view)
    }

    fn poll_wire_authority<F: Future>(
        future: Pin<&mut F>,
        foreign: &Cx,
        allow_io: bool,
    ) -> Poll<F::Output> {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        let _foreign = Cx::set_current(Some(foreign.clone()));
        let _restriction = (!allow_io)
            .then(|| Cx::push_restriction(CapSet::<true, true, true, false, true>::MASK));
        let depth = Cx::restriction_depth();
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        let result = future.poll(&mut task);
        let restored = Cx::current().unwrap();
        assert_eq!(restored.task_id(), foreign.task_id());
        assert_eq!(restored.budget().deadline, foreign.budget().deadline);
        assert_eq!(
            restored.is_cancel_requested(),
            foreign.is_cancel_requested()
        );
        assert_eq!(restored.capabilities().io, allow_io);
        assert_eq!(Cx::restriction_depth(), depth);
        result
    }

    #[test]
    fn closed_wire_callbacks_preserve_caller_and_host_authority_across_pending() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let foreign = Cx::for_testing_with_budget(asupersync::Budget::ZERO);
            foreign.set_cancel_requested(true);
            for boundary in [
                WireAuthorityBoundary::Receive,
                WireAuthorityBoundary::ModelContext,
                WireAuthorityBoundary::CatalogContinuation,
            ] {
                for (caller_io, initial_io, resumed_io) in [
                    (true, true, true),
                    (false, true, true),
                    (true, false, true),
                    (true, true, false),
                ] {
                    let caller = {
                        let _restriction = (!caller_io).then(|| {
                            Cx::push_restriction(CapSet::<true, true, true, false, true>::MASK)
                        });
                        Cx::current().unwrap()
                    };
                    let probe = WireAuthorityProbe::new(&cx);
                    let (mut host, mut view) =
                        authority_wire_host(&cx, boundary, probe.clone()).await;
                    let mut operation = Box::pin(host.process_next(&caller));
                    assert!(
                        poll_wire_authority(operation.as_mut(), &foreign, initial_io).is_pending()
                    );
                    assert!(
                        poll_wire_authority(operation.as_mut(), &foreign, resumed_io).is_pending()
                    );
                    let Poll::Ready(result) =
                        poll_wire_authority(operation.as_mut(), &foreign, true)
                    else {
                        panic!("the bounded callback must finish on its third poll");
                    };
                    drop(operation);
                    let allowed = caller_io && initial_io && resumed_io;
                    {
                        let observed = probe.observations.lock().unwrap();
                        assert_eq!(
                            observed.constructed,
                            if matches!(boundary, WireAuthorityBoundary::Receive) {
                                vec![caller_io && initial_io]
                            } else {
                                Vec::new()
                            }
                        );
                        assert_eq!(
                            observed.polls,
                            vec![caller_io && initial_io, allowed, allowed]
                        );
                        assert_eq!(observed.dropped, vec![allowed]);
                        assert_eq!(observed.commits, usize::from(allowed));
                    }
                    if matches!(boundary, WireAuthorityBoundary::Receive) && !allowed {
                        assert!(result.is_err());
                        let queued = host.transport.inner.receive_from_view(&cx).await.unwrap();
                        let queued: Value = serde_json::from_str(&queued).unwrap();
                        assert_eq!(queued["id"], "authority", "denial must not consume a frame");
                    } else {
                        result.unwrap();
                        let response: Value =
                            serde_json::from_str(&view.receive_from_host(&cx).await.unwrap())
                                .unwrap();
                        assert_eq!(response["id"], "authority");
                        assert_eq!(response.get("result").is_some(), allowed);
                        assert_eq!(response.get("error").is_some(), !allowed);
                    }
                    assert_eq!(
                        host.state.model_context.is_some(),
                        allowed && matches!(boundary, WireAuthorityBoundary::ModelContext)
                    );
                }
            }
        });
    }

    #[test]
    fn closed_wire_abandoned_callbacks_keep_narrower_resumed_cleanup_authority() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let foreign = Cx::for_testing_with_budget(asupersync::Budget::ZERO);
            foreign.set_cancel_requested(true);
            for boundary in [
                WireAuthorityBoundary::Receive,
                WireAuthorityBoundary::ModelContext,
                WireAuthorityBoundary::CatalogContinuation,
            ] {
                let probe = WireAuthorityProbe::new(&cx);
                let (mut host, _view) = authority_wire_host(&cx, boundary, probe.clone()).await;
                let mut operation = Box::pin(host.process_next(&cx));
                assert!(poll_wire_authority(operation.as_mut(), &foreign, true).is_pending());
                assert!(poll_wire_authority(operation.as_mut(), &foreign, false).is_pending());
                assert!(Cx::current().unwrap().capabilities().io);
                drop(operation);
                let observed = probe.observations.lock().unwrap();
                assert_eq!(
                    observed.constructed,
                    if matches!(boundary, WireAuthorityBoundary::Receive) {
                        vec![true]
                    } else {
                        Vec::new()
                    }
                );
                assert_eq!(observed.polls, vec![true, false]);
                assert_eq!(observed.dropped, vec![false]);
                assert_eq!(observed.commits, 0);
                assert!(host.state.model_context.is_none());
                assert!(Cx::current().unwrap().capabilities().io);
            }
        });
    }

    #[test]
    fn closed_wire_receive_requires_effective_time_only_when_waiting() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        let clock = Arc::new(asupersync::time::VirtualClock::new());
        let timer = asupersync::time::TimerDriverHandle::with_virtual_clock(clock);
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .with_timer_driver(timer.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for (caller_time, ambient_time) in [(true, true), (false, true), (true, false)] {
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    wire_configuration(),
                    WirePolicy,
                    activation_proof(),
                );
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let id = host
                    .send_host_request(
                        &cx,
                        McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                        None,
                    )
                    .await
                    .unwrap();
                view.receive_from_host(&cx).await.unwrap();
                let caller = {
                    let _restriction = (!caller_time).then(|| {
                        Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK)
                    });
                    Cx::current().unwrap()
                };
                assert_eq!(timer.pending_count(), 0);
                let mut operation = Box::pin(host.process_next(&caller));
                let polled = {
                    let _restriction = (!ambient_time).then(|| {
                        Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK)
                    });
                    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                    operation.as_mut().poll(&mut task)
                };
                if caller_time && ambient_time {
                    assert!(polled.is_pending());
                    assert!(timer.pending_count() > 0);
                } else {
                    assert!(matches!(
                        polled,
                        Poll::Ready(Err(McpAppsHostError::TimerUnavailable))
                    ));
                    assert_eq!(timer.pending_count(), 0);
                }
                drop(operation);
                assert_eq!(timer.pending_count(), 0);

                // The original request stays live, and an already-arrived
                // response needs no timer even under the same denied ceiling.
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":id,"result":{}}).to_string(),
                )
                .await
                .unwrap();
                let mut operation = Box::pin(host.process_next(&caller));
                let polled = {
                    let _restriction =
                        Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK);
                    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                    operation.as_mut().poll(&mut task)
                };
                assert!(matches!(polled, Poll::Ready(Ok(()))));
                drop(operation);
                assert!(matches!(
                    host.take_host_response(&id).unwrap().outcome,
                    McpAppsHostRequestOutcome::Ping
                ));
                assert_eq!(timer.pending_count(), 0);
            }
        });
    }

    #[test]
    fn closed_wire_policy_never_borrows_fallback_time_from_a_broader_caller() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        let clock = Arc::new(asupersync::time::VirtualClock::new());
        let timer = asupersync::time::TimerDriverHandle::with_virtual_clock(clock);
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .with_timer_driver(timer.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for (caller_time, ambient_time) in [(true, true), (false, true), (true, false)] {
                let policy = DeadlineWirePolicy::new(McpAppsRoutedMethod::UpdateModelContext, None);
                let entered = Arc::clone(&policy.entered);
                let committed = Arc::clone(&policy.committed);
                let dropped = Arc::clone(&policy.dropped);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    stateful_wire_configuration(),
                    policy,
                    activation_proof(),
                );
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":"no-time","method":"ui/update-model-context",
                        "params":{"content":[{"type":"text","text":"pending context"}]}})
                    .to_string(),
                )
                .await
                .unwrap();
                let caller = {
                    let _restriction = (!caller_time).then(|| {
                        Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK)
                    });
                    Cx::current().unwrap()
                };
                let mut operation = Box::pin(host.process_next(&caller));
                let polled = {
                    let _restriction = (!ambient_time).then(|| {
                        Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK)
                    });
                    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                    operation.as_mut().poll(&mut task)
                };
                if caller_time && ambient_time {
                    assert!(polled.is_pending());
                    assert!(timer.pending_count() > 0);
                } else {
                    assert!(matches!(polled, Poll::Ready(Ok(()))));
                    assert_eq!(timer.pending_count(), 0);
                }
                drop(operation);
                assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert_eq!(committed.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert!(host.state.model_context.is_none());
                assert_eq!(timer.pending_count(), 0);
                if !caller_time || !ambient_time {
                    let response: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    assert_eq!(response["id"], "no-time");
                    assert!(response.get("error").is_some());
                }

                // Immediate policy work remains usable without TIME authority.
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":"immediate","method":"ping","params":{}})
                        .to_string(),
                )
                .await
                .unwrap();
                let mut operation = Box::pin(host.process_next(&caller));
                let polled = {
                    let _restriction =
                        Cx::push_restriction(CapSet::<true, false, true, true, true>::MASK);
                    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                    operation.as_mut().poll(&mut task)
                };
                assert!(matches!(polled, Poll::Ready(Ok(()))));
                drop(operation);
                let response: Value =
                    serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                assert_eq!(response["id"], "immediate");
                assert_eq!(response["result"], json!({}));
                assert_eq!(timer.pending_count(), 0);
            }
        });
    }

    #[test]
    fn closed_wire_outbound_wait_drops_timer_wakers_under_retained_authority() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        struct HeldSendTransport {
            inner: McpAppsInMemoryWireHostTransport,
            hold_send: bool,
        }

        impl McpAppsWireBridgeTransport for HeldSendTransport {
            async fn send_to_view(
                &mut self,
                cx: &Cx,
                frame: String,
            ) -> Result<(), McpAppsHostError> {
                if self.hold_send {
                    std::future::pending::<()>().await;
                }
                self.inner.send_to_view(cx, frame).await
            }

            async fn receive_from_view(&mut self, cx: &Cx) -> Result<String, McpAppsHostError> {
                self.inner.receive_from_view(cx).await
            }
        }

        struct TimerWake {
            caller: Cx,
            dropped: Arc<Mutex<Vec<bool>>>,
        }

        #[allow(
            clippy::manual_noop_waker,
            reason = "Drop impl asserts caller Cx and I/O ceiling when the timer waker is released"
        )]
        impl std::task::Wake for TimerWake {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for TimerWake {
            fn drop(&mut self) {
                let current = Cx::current().unwrap();
                assert_eq!(current.task_id(), self.caller.task_id());
                assert_eq!(current.region_id(), self.caller.region_id());
                let allowed = match attempt_wire_callback_io() {
                    Ok(()) => true,
                    Err(error) => {
                        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                        false
                    }
                };
                self.dropped.lock().unwrap().push(allowed);
            }
        }

        let clock = Arc::new(asupersync::time::VirtualClock::new());
        let timer = asupersync::time::TimerDriverHandle::with_virtual_clock(clock);
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .with_timer_driver(timer.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for resumed_io in [true, false] {
                let (inner, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = McpAppsWireHost::new_negotiated(
                    HeldSendTransport {
                        inner,
                        hold_send: false,
                    },
                    wire_configuration(),
                    WirePolicy,
                    activation_proof(),
                );
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                host.transport.hold_send = true;
                let dropped = Arc::new(Mutex::new(Vec::new()));
                let waker = std::task::Waker::from(Arc::new(TimerWake {
                    caller: cx.clone(),
                    dropped: Arc::clone(&dropped),
                }));
                let mut operation = Box::pin(host.send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    None,
                ));
                {
                    let mut task = std::task::Context::from_waker(&waker);
                    assert!(operation.as_mut().poll(&mut task).is_pending());
                    let _restriction = (!resumed_io).then(|| {
                        Cx::push_restriction(CapSet::<true, true, true, false, true>::MASK)
                    });
                    assert!(operation.as_mut().poll(&mut task).is_pending());
                }
                assert_eq!(timer.pending_count(), 1);
                drop(waker);
                assert!(dropped.lock().unwrap().is_empty());
                let foreign = Cx::for_testing();
                let _foreign = Cx::set_current(Some(foreign.clone()));
                let depth = Cx::restriction_depth();
                drop(operation);
                assert_eq!(*dropped.lock().unwrap(), vec![resumed_io]);
                assert_eq!(timer.pending_count(), 0);
                assert!(host.disconnected);
                assert_eq!(Cx::current().unwrap().task_id(), foreign.task_id());
                assert!(Cx::current().unwrap().capabilities().io);
                assert_eq!(Cx::restriction_depth(), depth);
            }
        });
    }

    #[test]
    fn closed_wire_catalog_cursor_draw_honors_the_active_entropy_ceiling() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        block_on(async {
            let cx = Cx::current().unwrap();
            for (caller_entropy, ambient_entropy) in [(true, true), (false, true), (true, false)] {
                let (mut host, mut view) = catalog_host(&cx).await;
                host.policy.responses.push_back(Ok(catalog_page(
                    McpAppsRoutedMethod::ResourcesList,
                    Some("upstream-entropy-page"),
                )));
                let caller = {
                    let _restriction = (!caller_entropy).then(|| {
                        Cx::push_restriction(CapSet::<true, true, false, true, true>::MASK)
                    });
                    Cx::current().unwrap()
                };
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":"entropy","method":"resources/list","params":{}})
                        .to_string(),
                )
                .await
                .unwrap();
                let mut operation = Box::pin(host.process_next(&caller));
                let polled = {
                    let _restriction = (!ambient_entropy).then(|| {
                        Cx::push_restriction(CapSet::<true, true, false, true, true>::MASK)
                    });
                    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                    operation.as_mut().poll(&mut task)
                };
                assert!(matches!(polled, Poll::Ready(Ok(()))));
                drop(operation);
                let response: Value =
                    serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                let allowed = caller_entropy && ambient_entropy;
                assert_eq!(response.get("result").is_some(), allowed);
                assert_eq!(response.get("error").is_some(), !allowed);
                assert_eq!(host.server_catalogs.cursors.len(), usize::from(allowed));
                assert_eq!(host.policy.observed.len(), 1);
                if allowed {
                    assert!(response["result"]["nextCursor"].is_string());
                }
            }
        });
    }

    #[test]
    fn closed_wire_catalog_postprocessing_retains_a_narrower_pending_poll() {
        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        struct YieldingCatalogPolicy {
            observed: Arc<Mutex<Vec<bool>>>,
        }

        impl McpAppsWireHostPolicy for YieldingCatalogPolicy {
            async fn dispatch_reused_request(
                &mut self,
                _cx: &Cx,
                _cancellation: &McpRequestCancellation,
                method: McpAppsRoutedMethod,
                _params: Option<Value>,
            ) -> Result<Value, McpAppsHostError> {
                let mut remaining_yields = 2;
                poll_fn(|_| {
                    self.observed
                        .lock()
                        .unwrap()
                        .push(Cx::current().unwrap().capabilities().entropy);
                    if remaining_yields > 0 {
                        remaining_yields -= 1;
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
                Ok(catalog_page(method, Some("private-next-page")))
            }
        }

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for middle_poll_entropy in [true, false] {
                let observed = Arc::new(Mutex::new(Vec::new()));
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    wire_configuration(),
                    YieldingCatalogPolicy {
                        observed: Arc::clone(&observed),
                    },
                    activation_proof(),
                );
                host.bind_server_catalogs(catalog_binding(), true).unwrap();
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc":"2.0","id":"yielded-catalog","method":"resources/list","params":{}})
                        .to_string(),
                )
                .await
                .unwrap();
                let mut operation = Box::pin(host.process_next(&cx));
                let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(operation.as_mut().poll(&mut task).is_pending());
                {
                    let _restriction = (!middle_poll_entropy).then(|| {
                        Cx::push_restriction(CapSet::<true, true, false, true, true>::MASK)
                    });
                    assert!(operation.as_mut().poll(&mut task).is_pending());
                }
                assert!(Cx::current().unwrap().capabilities().entropy);
                assert!(matches!(
                    operation.as_mut().poll(&mut task),
                    Poll::Ready(Ok(()))
                ));
                drop(operation);
                assert_eq!(
                    *observed.lock().unwrap(),
                    vec![true, middle_poll_entropy, middle_poll_entropy]
                );
                let response: Value =
                    serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                assert_eq!(response["id"], "yielded-catalog");
                assert_eq!(response.get("result").is_some(), middle_poll_entropy);
                assert_eq!(response.get("error").is_some(), !middle_poll_entropy);
                assert_eq!(
                    host.server_catalogs.cursors.len(),
                    usize::from(middle_poll_entropy)
                );
                assert!(!response.to_string().contains("private-next-page"));
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                assert!(Cx::current().unwrap().capabilities().entropy);
            }
        });
    }

    #[test]
    fn closed_wire_sandbox_policy_controls_initialization_grants_and_is_frozen() {
        use fastmcp_protocol::{
            McpAppsCspDirective, McpAppsResourceMetadata, McpAppsSandboxHostPolicy,
            McpAppsSandboxPermission, McpAppsSandboxPolicy,
        };
        block_on(async {
            let cx = Cx::for_testing();
            for (consented, override_policy) in [(true, false), (false, false), (true, true)] {
                let metadata: McpAppsResourceMetadata = serde_json::from_value(json!({
                    "csp": {"connectDomains": ["https://api.example.test"]},
                    "permissions": {"camera": {}, "microphone": {}}
                }))
                .unwrap();
                let host_policy = McpAppsSandboxHostPolicy::default()
                    .allow_pinned_local_sources()
                    .allow_source(McpAppsCspDirective::ConnectSrc, "https://api.example.test")
                    .unwrap()
                    .with_permissions(
                        [McpAppsSandboxPermission::Camera],
                        [McpAppsSandboxPermission::Camera],
                        [McpAppsSandboxPermission::Camera],
                        consented.then_some(McpAppsSandboxPermission::Camera),
                    );
                let compiled =
                    McpAppsSandboxPolicy::compile(Some(&metadata), &host_policy).unwrap();
                let expected = compiled.clone();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut callback = state_recording_policy();
                if override_policy {
                    callback.advertised = Some(
                        serde_json::from_value(json!({
                            "sandbox": {
                                "permissions": {"camera": {}, "microphone": {}, "clipboardWrite": {}},
                                "csp": {"connectDomains": ["https://unapproved.example.test"]}
                            }
                        }))
                        .unwrap(),
                    );
                }
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    wire_configuration(),
                    callback,
                    activation_proof(),
                )
                .with_sandbox_policy(compiled)
                .unwrap()
                .with_effects(());
                assert_eq!(host.sandbox_policy(), Some(&expected));
                let response = stateful_wire_request(
                    &mut host, &mut view, &cx, "sandbox-init", "ui/initialize",
                    json!({
                        "appInfo": {"name": "sandbox-view", "version": "1"},
                        "appCapabilities": {}, "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION
                    }),
                ).await;
                if override_policy {
                    assert!(response.get("error").is_some());
                    assert!(response.get("result").is_none());
                    assert!(host.state.capabilities.is_none());
                    assert!(!response.to_string().contains("unapproved"));
                    assert_eq!(host.sandbox_policy(), Some(&expected));
                    continue;
                }
                let sandbox = &response["result"]["hostCapabilities"]["sandbox"];
                assert_eq!(sandbox["permissions"].get("camera").is_some(), consented);
                assert!(sandbox["permissions"].get("microphone").is_none());
                assert!(sandbox["permissions"].get("clipboardWrite").is_none());
                assert_eq!(
                    sandbox["csp"]["connectDomains"],
                    json!(["https://api.example.test"])
                );
                assert!(!response.to_string().contains("unapproved"));
                assert_eq!(
                    host.state
                        .capabilities
                        .as_ref()
                        .unwrap()
                        .sandbox
                        .as_ref()
                        .unwrap()
                        .permissions,
                    Some(expected.granted_permissions())
                );
                assert!(matches!(
                    host.with_sandbox_policy(expected),
                    Err(McpAppsHostError::Bridge(
                        McpAppsBridgeError::InvalidLifecycle
                    ))
                ));
            }
        });
    }

    struct ViewOperationDrop(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for ViewOperationDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct DeadlineWirePolicy {
        delayed_method: McpAppsRoutedMethod,
        delay_nanos: Option<u64>,
        entered: Arc<std::sync::atomic::AtomicUsize>,
        committed: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl DeadlineWirePolicy {
        fn new(delayed_method: McpAppsRoutedMethod, delay_nanos: Option<u64>) -> Self {
            Self {
                delayed_method,
                delay_nanos,
                entered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                committed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                dropped: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }

        async fn before_commit(&self, method: McpAppsRoutedMethod) {
            if method != self.delayed_method {
                return;
            }
            self.entered
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _drop = ViewOperationDrop(Arc::clone(&self.dropped));
            if let Some(delay) = self.delay_nanos {
                let cx = Cx::current().expect("policy runs in the caller's context");
                Sleep::new(cx.now().saturating_add_nanos(delay)).await;
            } else {
                std::future::pending::<()>().await;
            }
            self.committed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl McpAppsWireHostPolicy for DeadlineWirePolicy {
        async fn initialize(
            &mut self,
            _params: &McpAppsPinnedInitializeParams,
            configuration: &McpAppsWireHostConfiguration,
        ) -> McpAppsPinnedInitializeResult {
            self.before_commit(McpAppsRoutedMethod::Initialize).await;
            configuration.initialize_result()
        }

        async fn operation(
            &mut self,
            method: McpAppsRoutedMethod,
            _params: Option<&Value>,
        ) -> Result<Value, McpAppsHostError> {
            self.before_commit(method).await;
            Ok(json!({}))
        }

        async fn update_model_context(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            _params: &McpAppsUpdateModelContextParams,
        ) -> Result<(), McpAppsHostError> {
            self.before_commit(McpAppsRoutedMethod::UpdateModelContext)
                .await;
            Ok(())
        }

        async fn request_display_mode(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            params: McpAppsDisplayModeParams,
            _current: Option<McpAppsDisplayMode>,
        ) -> Result<McpAppsDisplayModeParams, McpAppsHostError> {
            self.before_commit(McpAppsRoutedMethod::RequestDisplayMode)
                .await;
            Ok(params)
        }

        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            method: McpAppsRoutedMethod,
            _params: Option<Value>,
        ) -> Result<Value, McpAppsHostError> {
            self.before_commit(method).await;
            Ok(match method {
                McpAppsRoutedMethod::ToolsCall => {
                    json!({"content":[{"type":"text","text":"finished"}]})
                }
                McpAppsRoutedMethod::ResourcesRead => {
                    json!({"contents":[{"uri":"test://deadline","text":"finished"}]})
                }
                _ => panic!("deadline fixture expected a reused core method"),
            })
        }
    }

    fn run_view_operation_deadline_lab(operation: impl Future<Output = ()> + Send + 'static) {
        let mut lab = asupersync::lab::LabRuntime::new(
            asupersync::lab::LabConfig::new(85_904)
                .with_auto_advance()
                .max_steps(512),
        );
        let budget = asupersync::Budget::INFINITE;
        let region = lab.state.create_root_region(budget);
        let (task, mut handle) = lab.state.create_task(region, budget, operation).unwrap();
        lab.scheduler.lock().schedule(task, budget.priority);
        let report = lab.run_with_auto_advance();
        assert_eq!(
            report.termination,
            asupersync::lab::runtime::AutoAdvanceTermination::Quiescent
        );
        assert_eq!(handle.try_join().unwrap(), Some(()), "every wire row ran");
    }

    #[test]
    fn closed_wire_view_operation_deadline_bounds_every_effect_and_reused_request() {
        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            for (method, name, params) in [
                (
                    McpAppsRoutedMethod::UpdateModelContext,
                    "ui/update-model-context",
                    json!({"content":[{"type":"text","text":"new context"}]}),
                ),
                (
                    McpAppsRoutedMethod::RequestDisplayMode,
                    "ui/request-display-mode",
                    json!({"mode":"fullscreen"}),
                ),
                (
                    McpAppsRoutedMethod::OpenLink,
                    "ui/open-link",
                    json!({"url":"https://example.com/"}),
                ),
                (
                    McpAppsRoutedMethod::DownloadFile,
                    "ui/download-file",
                    json!({"contents":[{"uri":"test://download","text":"download"}]}),
                ),
                (
                    McpAppsRoutedMethod::Message,
                    "ui/message",
                    json!({"role":"user","content":[{"type":"text","text":"message"}]}),
                ),
                (
                    McpAppsRoutedMethod::ToolsCall,
                    "tools/call",
                    json!({"name":"deadline_tool","arguments":{}}),
                ),
                (
                    McpAppsRoutedMethod::ResourcesRead,
                    "resources/read",
                    json!({"uri":"test://deadline"}),
                ),
            ] {
                for completes in [true, false] {
                    let delay = VIEW_OPERATION_IDLE_NANOS - if completes { 1_000_000 } else { 0 };
                    let policy = DeadlineWirePolicy::new(method, Some(delay));
                    let entered = Arc::clone(&policy.entered);
                    let committed = Arc::clone(&policy.committed);
                    let dropped = Arc::clone(&policy.dropped);
                    let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                    let mut host = McpAppsWireHost::new_negotiated(
                        transport,
                        stateful_wire_configuration(),
                        policy,
                        activation_proof(),
                    );
                    activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                    view.send_to_host(
                        &cx,
                        json!({
                            "jsonrpc":"2.0","id":"bounded","method":name,"params":params
                        })
                        .to_string(),
                    )
                    .await
                    .unwrap();
                    // A queued sibling must not refresh the first request's
                    // clock or lose its own correlation when that request expires.
                    view.send_to_host(
                        &cx,
                        json!({
                            "jsonrpc":"2.0","id":"sibling","method":"ping","params":{}
                        })
                        .to_string(),
                    )
                    .await
                    .unwrap();
                    let started = cx.now();
                    host.process_next(&cx).await.unwrap();
                    let response: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    assert_eq!(response["id"], "bounded");
                    assert_eq!(
                        response.get("result").is_some(),
                        completes,
                        "{name}: {response}"
                    );
                    if !completes {
                        assert_eq!(response["error"]["code"], -32_000);
                        assert_eq!(
                            cx.now().as_nanos() - started.as_nanos(),
                            VIEW_OPERATION_IDLE_NANOS
                        );
                    }
                    assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 1);
                    assert_eq!(
                        committed.load(std::sync::atomic::Ordering::SeqCst),
                        usize::from(completes)
                    );
                    assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
                    if method == McpAppsRoutedMethod::UpdateModelContext {
                        assert_eq!(host.state.model_context.is_some(), completes);
                    }
                    if method == McpAppsRoutedMethod::RequestDisplayMode {
                        assert_eq!(
                            host.display_mode(),
                            Some(if completes {
                                McpAppsDisplayMode::Fullscreen
                            } else {
                                McpAppsDisplayMode::Inline
                            })
                        );
                    }
                    host.process_next(&cx).await.unwrap();
                    let sibling: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    assert_eq!(sibling, json!({"jsonrpc":"2.0","id":"sibling","result":{}}));
                    assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                    assert_eq!(
                        stateful_wire_request(
                            &mut host,
                            &mut view,
                            &cx,
                            "bounded",
                            "ping",
                            json!({})
                        )
                        .await["result"],
                        json!({}),
                        "the completed or expired correlation was released once",
                    );
                }
            }
        });
    }

    #[test]
    fn closed_wire_view_operation_deadline_bounds_initialization_without_promoting_lifecycle() {
        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            for completes in [true, false] {
                let delay = VIEW_OPERATION_IDLE_NANOS - if completes { 1_000_000 } else { 0 };
                let policy = DeadlineWirePolicy::new(McpAppsRoutedMethod::Initialize, Some(delay));
                let committed = Arc::clone(&policy.committed);
                let dropped = Arc::clone(&policy.dropped);
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    wire_configuration(),
                    policy,
                    activation_proof(),
                );
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "bounded-init",
                    "ui/initialize",
                    json!({
                        "appInfo":{"name":"view","version":"1"}, "appCapabilities":{},
                        "protocolVersion":MCP_APPS_HOST_VIEW_PROTOCOL_VERSION
                    }),
                )
                .await;
                assert_eq!(response.get("result").is_some(), completes);
                assert_eq!(
                    committed.load(std::sync::atomic::Ordering::SeqCst),
                    usize::from(completes)
                );
                assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert_eq!(host.state.capabilities.is_some(), completes);
                assert_eq!(
                    host.lifecycle() == McpAppsBridgeLifecycle::AwaitingInitialized,
                    completes
                );
                assert_eq!(
                    stateful_wire_request(&mut host, &mut view, &cx, "probe", "ping", json!({}))
                        .await["result"],
                    json!({}),
                );
            }
        });
    }

    #[test]
    fn closed_wire_view_operation_deadline_without_timer_refuses_pending_effect_only() {
        block_on(async {
            let cx = Cx::for_testing();
            let policy = DeadlineWirePolicy::new(McpAppsRoutedMethod::UpdateModelContext, None);
            let committed = Arc::clone(&policy.committed);
            let dropped = Arc::clone(&policy.dropped);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                stateful_wire_configuration(),
                policy,
                activation_proof(),
            );
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "no-timer",
                "ui/update-model-context",
                json!({"content":[{"type":"text","text":"must not commit"}]}),
            )
            .await;
            assert_eq!(response["error"]["code"], -32_000);
            assert_eq!(committed.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(host.state.model_context.is_none());
            assert_eq!(
                stateful_wire_request(&mut host, &mut view, &cx, "no-timer", "ping", json!({}))
                    .await["result"],
                json!({}),
            );
        });
    }

    #[test]
    fn closed_wire_view_operation_deadline_does_not_delay_matching_cancellation() {
        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            let policy = DeadlineWirePolicy::new(McpAppsRoutedMethod::UpdateModelContext, None);
            let entered = Arc::clone(&policy.entered);
            let committed = Arc::clone(&policy.committed);
            let dropped = Arc::clone(&policy.dropped);
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                stateful_wire_configuration(),
                policy,
                activation_proof(),
            );
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc":"2.0","id":"cancelled","method":"ui/update-model-context",
                    "params":{"content":[{"type":"text","text":"must not commit"}]}
                })
                .to_string(),
            )
            .await
            .unwrap();
            let started = cx.now();
            let mut pending = Box::pin(host.process_next(&cx));
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 1);
                Poll::Ready(())
            })
            .await;
            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc":"2.0","method":"notifications/cancelled",
                    "params":{"requestId":"cancelled"}
                })
                .to_string(),
            )
            .await
            .unwrap();
            pending.await.unwrap();
            assert_eq!(
                cx.now(),
                started,
                "cancellation must not wait for its deadline"
            );
            assert_eq!(committed.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(host.state.model_context.is_none());
            assert_eq!(
                stateful_wire_request(&mut host, &mut view, &cx, "cancelled", "ping", json!({}))
                    .await,
                json!({"jsonrpc":"2.0","id":"cancelled","result":{}}),
                "matching cancellation emits no stale response and releases only its correlation",
            );
        });
    }

    struct SamplingEffects {
        allow: bool,
        yield_once: bool,
        response: Value,
        extension: Option<&'static str>,
        events: Arc<Mutex<Vec<Value>>>,
        cancellation: Arc<Mutex<Option<McpRequestCancellation>>>,
    }

    impl McpAppsWireHostEffects for SamplingEffects {
        async fn sampling_create_message(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: &McpAppsSamplingParams,
        ) -> Result<McpAppsSamplingResult, McpAppsHostError> {
            self.events.lock().unwrap().push(json!({"request": params}));
            *self.cancellation.lock().unwrap() = Some(cancellation.clone());
            if !self.allow {
                return Err(wire_policy_denied());
            }
            if self.yield_once {
                let mut yielded = false;
                poll_fn(|task| {
                    if yielded {
                        Poll::Ready(())
                    } else {
                        yielded = true;
                        task.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
            }
            wire_policy_checkpoint(cx, cancellation)?;
            self.events.lock().unwrap().push(json!({"completed": true}));
            let mut answer: McpAppsSamplingResult =
                serde_json::from_value(self.response.clone())
                    .map_err(|_| McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))?;
            if let Some(key) = self.extension
                && let fastmcp_protocol::FinalSamplingMessageContent::Block(
                    fastmcp_protocol::common_types::SamplingContentBlock::Text {
                        additional, ..
                    },
                ) = &mut answer.content
            {
                additional.insert(key.to_owned(), json!("host-local-marker"));
            }
            Ok(answer)
        }
    }

    fn sampling_effects() -> SamplingEffects {
        SamplingEffects {
            allow: true,
            yield_once: false,
            extension: None,
            response: json!({
                "role": "assistant", "model": "host-selected-model",
                "content": {"type": "text", "text": "A host-reviewed answer"},
                "stopReason": "endTurn"
            }),
            events: Arc::new(Mutex::new(Vec::new())),
            cancellation: Arc::new(Mutex::new(None)),
        }
    }

    fn sampling_params(tools: bool) -> Value {
        let mut params = json!({
            "messages": [{"role": "user", "content": {"type": "text", "text": "Summarize this selection"}}],
            "maxTokens": 256,
            "systemPrompt": "Keep the response brief",
            "includeContext": "none",
            "modelPreferences": {"hints": [{"name": "preferred-model"}]}
        });
        if tools {
            params["tools"] = json!([{"name": "calculate", "inputSchema": {"type": "object"}}]);
            params["toolChoice"] = json!({"mode": "auto"});
        }
        params
    }

    #[test]
    fn closed_wire_sampling_effects_consent_controls_disclosure_without_mcp_forwarding() {
        block_on(async {
            for allow in [true, false] {
                let cx = Cx::for_testing();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut configuration = wire_configuration();
                configuration.host_capabilities.sampling =
                    Some(McpAppsSamplingCapability::default());
                let mut effects = sampling_effects();
                effects.allow = allow;
                let events = Arc::clone(&effects.events);
                let expected = effects.response.clone();
                let policy = state_recording_policy();
                let forwarded = Arc::clone(&policy.entries);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    configuration,
                    policy,
                    activation_proof(),
                )
                .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let params = sampling_params(false);
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "sample",
                    "sampling/createMessage",
                    params.clone(),
                )
                .await;
                assert_eq!(response.get("result").is_some(), allow, "{response}");
                assert_eq!(response.get("error").is_some(), !allow);
                if allow {
                    assert_eq!(response["result"], expected);
                    assert!(response["result"].get("resultType").is_none());
                }
                let observed = events.lock().unwrap();
                assert_eq!(observed[0], json!({"request": params}));
                assert_eq!(observed.len(), if allow { 2 } else { 1 });
                assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            }
        });
    }

    #[test]
    fn closed_wire_sampling_requires_committed_capability_and_separate_tool_consent() {
        block_on(async {
            for (capabilities, tools, permitted) in [
                (json!({}), false, false),
                (json!({"sampling": {}}), false, true),
                (json!({"sampling": {}}), true, false),
                (json!({"sampling": {"tools": {}}}), true, true),
            ] {
                let cx = Cx::for_testing();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut configuration = wire_configuration();
                configuration.host_capabilities.sampling =
                    Some(serde_json::from_value(json!({"tools": {}})).unwrap());
                let mut policy = state_recording_policy();
                // The actual initialize reply, not the preconfigured upper
                // bound, owns permission for subsequent View requests.
                policy.advertised = Some(serde_json::from_value(capabilities).unwrap());
                let effects = sampling_effects();
                let events = Arc::clone(&effects.events);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    configuration,
                    policy,
                    activation_proof(),
                )
                .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "capability",
                    "sampling/createMessage",
                    sampling_params(tools),
                )
                .await;
                assert_eq!(response.get("result").is_some(), permitted, "{response}");
                assert_eq!(events.lock().unwrap().len(), if permitted { 2 } else { 0 });
            }

            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut configuration = wire_configuration();
            configuration.host_capabilities.sampling = Some(McpAppsSamplingCapability::default());
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                configuration,
                state_recording_policy(),
                activation_proof(),
            )
            .with_effects(());
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "default-denies",
                "sampling/createMessage",
                sampling_params(false),
            )
            .await;
            assert!(
                response.get("error").is_some(),
                "advertisement alone grants no consent"
            );
        });
    }

    #[test]
    fn closed_wire_sampling_tool_choice_without_tools_requires_tool_capability() {
        block_on(async {
            for tools_permitted in [false, true] {
                let cx = Cx::for_testing();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let mut configuration = wire_configuration();
                configuration.host_capabilities.sampling =
                    Some(serde_json::from_value(json!({"tools": {}})).unwrap());
                let mut policy = state_recording_policy();
                policy.advertised = Some(
                    serde_json::from_value(if tools_permitted {
                        json!({"sampling": {"tools": {}}})
                    } else {
                        json!({"sampling": {}})
                    })
                    .unwrap(),
                );
                let forwarded = Arc::clone(&policy.entries);
                let effects = sampling_effects();
                let events = Arc::clone(&effects.events);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    configuration,
                    policy,
                    activation_proof(),
                )
                .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let mut params = sampling_params(false);
                params["toolChoice"] = json!({"mode": "auto"});
                assert!(params.get("tools").is_none());
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "choice-only",
                    "sampling/createMessage",
                    params.clone(),
                )
                .await;
                assert_eq!(
                    response.get("result").is_some(),
                    tools_permitted,
                    "{response}"
                );
                assert_eq!(response.get("error").is_some(), !tools_permitted);
                let observed = events.lock().unwrap();
                if tools_permitted {
                    assert_eq!(
                        observed.as_slice(),
                        &[json!({"request": params}), json!({"completed": true})]
                    );
                } else {
                    assert!(
                        observed.is_empty(),
                        "toolChoice needs tool consent before entering the callback"
                    );
                }
                assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            }
        });
    }

    #[test]
    fn closed_wire_sampling_checks_edited_answers_before_disclosing_to_view() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut configuration = wire_configuration();
            configuration.host_capabilities.sampling = Some(McpAppsSamplingCapability::default());
            let effects = sampling_effects();
            let events = Arc::clone(&effects.events);
            let policy = state_recording_policy();
            let forwarded = Arc::clone(&policy.entries);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                configuration,
                policy,
                activation_proof(),
            )
            .with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            for key in ["text", "example.org/text"] {
                host.policy.effects.extension = Some(key);
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "edited",
                    "sampling/createMessage",
                    sampling_params(false),
                )
                .await;
                if key == "text" {
                    assert_eq!(
                        response,
                        json!({"jsonrpc":"2.0","id":"edited",
                            "error":{"code":-32_000,"message":"MCP Apps request rejected"}})
                    );
                    assert_eq!(events.lock().unwrap().len(), 2);
                } else {
                    assert_eq!(response["id"], "edited");
                    assert_eq!(
                        response["result"]["content"]["text"],
                        "A host-reviewed answer"
                    );
                    assert_eq!(response["result"]["content"][key], "host-local-marker");
                    assert_eq!(events.lock().unwrap().len(), 4);
                }
                assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            }
        });
    }

    #[test]
    fn closed_wire_sampling_result_shape_is_bound_to_original_tool_request() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut configuration = wire_configuration();
            configuration.host_capabilities.sampling =
                Some(serde_json::from_value(json!({"tools": {}})).unwrap());
            let mut effects = sampling_effects();
            effects.response["content"] = json!([
                {"type": "tool_use", "id": "calculation", "name": "calculate", "input": {}}
            ]);
            effects.response["stopReason"] = json!("toolUse");
            let expected = effects.response.clone();
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                configuration,
                state_recording_policy(),
                activation_proof(),
            )
            .with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let mut foreign = sampling_params(true);
            foreign["tools"][0]["name"] = json!("other");
            let rejected = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "shape",
                "sampling/createMessage",
                foreign,
            )
            .await;
            assert_eq!(
                rejected,
                json!({"jsonrpc":"2.0","id":"shape",
                    "error":{"code":-32_000,"message":"MCP Apps request rejected"}})
            );
            let mut constrained = sampling_params(true);
            constrained["tools"][0]["inputSchema"]["required"] = json!(["operand"]);
            let missing_operand = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "shape",
                "sampling/createMessage",
                constrained,
            )
            .await;
            assert_eq!(missing_operand, rejected);
            for tools in [false, true] {
                // Reuse the same ID to prove a rejected response retires its
                // correlation, while never leaking tool content to a plain request.
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "shape",
                    "sampling/createMessage",
                    sampling_params(tools),
                )
                .await;
                assert_eq!(response.get("result").is_some(), tools, "{response}");
                if tools {
                    assert_eq!(response["result"], expected);
                }
            }
        });
    }

    #[test]
    fn closed_wire_sampling_oversized_typed_result_is_sanitized_and_releases_correlation() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut configuration = wire_configuration();
            configuration.host_capabilities.sampling =
                Some(serde_json::from_value(json!({"tools": {}})).unwrap());
            let mut effects = sampling_effects();
            let private_marker = "private-sampled-content-marker:";
            let text = format!(
                "{private_marker}{}",
                "x".repeat(fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES - private_marker.len())
            );
            let block_count = fastmcp_protocol::MAX_MCP_APPS_BRIDGE_MESSAGE_BYTES
                / fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES
                + 1;
            effects.response["content"] =
                json!(vec![json!({"type": "text", "text": text}); block_count]);
            let sampled: McpAppsSamplingResult =
                serde_json::from_value(effects.response.clone()).unwrap();
            let sampled = serde_json::to_value(sampled).unwrap();
            let params = sampling_params(true);
            let typed_params: McpAppsSamplingParams =
                serde_json::from_value(params.clone()).unwrap();
            // Every individual block is valid; only the combined wire frame
            // exceeds the limit. This reaches the actual response preflight.
            McpAppsJsonRpcEnvelope::validate_sampling_response_for(&typed_params, &sampled)
                .unwrap();
            assert!(matches!(
                McpAppsJsonRpcEnvelope::Response {
                    id: McpAppsJsonRpcRequestId::string("sample-too-large".into()).unwrap(),
                    result: sampled,
                }
                .encode(McpAppsBridgeDirection::HostToView),
                Err(McpAppsBridgeError::MessageTooLarge)
            ));
            let events = Arc::clone(&effects.events);
            let policy = state_recording_policy();
            let forwarded = Arc::clone(&policy.entries);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                configuration,
                policy,
                activation_proof(),
            )
            .with_effects(effects);
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "sample-too-large",
                "sampling/createMessage",
                params.clone(),
            )
            .await;
            assert_eq!(
                response,
                json!({
                    "jsonrpc": "2.0", "id": "sample-too-large",
                    "error": {"code": -32_000, "message": "MCP Apps request rejected"}
                })
            );
            assert!(!response.to_string().contains(private_marker));
            assert_eq!(
                events.lock().unwrap().len(),
                2,
                "the typed callback completed before its response was refused"
            );

            let expected = sampling_effects().response;
            host.policy.effects.response = expected.clone();
            // Reusing the rejected request's ID proves its correlation was
            // released and a healthy sampling operation can still complete.
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "sample-too-large",
                "sampling/createMessage",
                params,
            )
            .await;
            assert_eq!(response["result"], expected);
            assert_eq!(events.lock().unwrap().len(), 4);
            assert_eq!(forwarded.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
        });
    }

    #[test]
    fn closed_wire_sampling_cancellation_suppresses_only_the_matching_response() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for matching in [true, false] {
                let cx = Cx::current().unwrap();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut configuration = wire_configuration();
                configuration.host_capabilities.sampling =
                    Some(McpAppsSamplingCapability::default());
                let mut effects = sampling_effects();
                effects.yield_once = true;
                let events = Arc::clone(&effects.events);
                let cancellation = Arc::clone(&effects.cancellation);
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    configuration,
                    state_recording_policy(),
                    activation_proof(),
                )
                .with_effects(effects);
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({
                        "jsonrpc": "2.0", "id": "sample", "method": "sampling/createMessage",
                        "params": sampling_params(false)
                    })
                    .to_string(),
                )
                .await
                .unwrap();
                view.send_to_host(
                    &cx,
                    json!({
                        "jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": if matching { "sample" } else { "unrelated" }}
                    })
                    .to_string(),
                )
                .await
                .unwrap();
                let outcome = host.process_next(&cx).await;
                if matching {
                    outcome.unwrap();
                    assert_eq!(events.lock().unwrap().len(), 1);
                    assert!(
                        cancellation
                            .lock()
                            .unwrap()
                            .as_ref()
                            .unwrap()
                            .is_cancel_requested()
                    );
                } else {
                    assert!(matches!(
                        outcome,
                        Err(McpAppsHostError::Bridge(
                            McpAppsBridgeError::UnknownCorrelation
                        ))
                    ));
                    assert_eq!(events.lock().unwrap().len(), 2);
                    assert!(
                        !cancellation
                            .lock()
                            .unwrap()
                            .as_ref()
                            .unwrap()
                            .is_cancel_requested()
                    );
                    let response: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    assert_eq!(response["id"], "sample");
                    assert!(response.get("result").is_some());
                }
                let response =
                    stateful_wire_request(&mut host, &mut view, &cx, "alive", "ping", json!({}))
                        .await;
                assert_eq!(response["result"], json!({}));
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
            }
        });
    }

    #[test]
    fn closed_wire_context_policy_commits_replacements_clearing_and_denial() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                stateful_wire_configuration(),
                state_recording_policy(),
                activation_proof(),
            );
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let replacement = json!({"content": [
                {"type": "text", "text": "a selected region"},
                {"type": "image", "data": "YQ==", "mimeType": "image/png"}
            ], "structuredContent": {"selected": [1, 2]}});
            for (index, value) in [replacement.clone(), json!({"content": []}), json!({})]
                .into_iter()
                .enumerate()
            {
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    &format!("context-{index}"),
                    "ui/update-model-context",
                    value.clone(),
                )
                .await;
                assert_eq!(response["result"], json!({}));
                assert_eq!(
                    serde_json::to_value(host.model_context().unwrap()).unwrap(),
                    value
                );
                assert_eq!(
                    host.policy.changes.lock().unwrap().last(),
                    Some(&json!({"context": value}))
                );
            }
            assert_eq!(host.policy.changes.lock().unwrap().len(), 3);
            for invalid in [json!({"content": null}), json!({"structuredContent": null})] {
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "invalid-null",
                    "ui/update-model-context",
                    invalid,
                )
                .await;
                assert!(response.get("error").is_some());
                assert_eq!(
                    serde_json::to_value(host.model_context().unwrap()).unwrap(),
                    json!({})
                );
                assert_eq!(
                    host.policy
                        .entries
                        .load(std::sync::atomic::Ordering::SeqCst),
                    3
                );
                assert_eq!(host.policy.changes.lock().unwrap().len(), 3);
            }
            host.policy.context = ContextDecision::Refuse;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "refused",
                "ui/update-model-context",
                replacement,
            )
            .await;
            assert!(response.get("error").is_some());
            assert_eq!(
                serde_json::to_value(host.model_context().unwrap()).unwrap(),
                json!({})
            );
            assert_eq!(host.policy.changes.lock().unwrap().len(), 3);
            assert_eq!(
                host.policy
                    .entries
                    .load(std::sync::atomic::Ordering::SeqCst),
                4
            );
            host.begin_teardown(&cx).await.unwrap();
            assert!(host.model_context().is_none());
        });
    }

    #[test]
    fn closed_wire_context_admission_uses_committed_capabilities_before_any_host_effect() {
        block_on(async {
            for missing in [
                None,
                Some("method"),
                Some("text"),
                Some("image"),
                Some("structuredContent"),
            ] {
                let cx = Cx::for_testing();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let configuration = stateful_wire_configuration();
                let mut advertised =
                    serde_json::to_value(&configuration.host_capabilities).unwrap();
                if let Some(missing) = missing {
                    if missing == "method" {
                        advertised
                            .as_object_mut()
                            .unwrap()
                            .remove("updateModelContext");
                    } else {
                        advertised["updateModelContext"]
                            .as_object_mut()
                            .unwrap()
                            .remove(missing);
                    }
                }
                let mut policy = state_recording_policy();
                policy.advertised = Some(serde_json::from_value(advertised).unwrap());
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    configuration,
                    policy,
                    activation_proof(),
                );
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                let response = stateful_wire_request(
                    &mut host,
                    &mut view,
                    &cx,
                    "mixed",
                    "ui/update-model-context",
                    json!({"content": [
                        {"type": "text", "text": "first allowed block"},
                        {"type": "image", "data": "YQ==", "mimeType": "image/png"}
                    ], "structuredContent": {}}),
                )
                .await;
                let admitted = missing.is_none();
                assert_eq!(
                    response.get("result").is_some(),
                    admitted,
                    "{missing:?}: {response}"
                );
                assert_eq!(host.model_context().is_some(), admitted);
                assert_eq!(
                    host.policy
                        .entries
                        .load(std::sync::atomic::Ordering::SeqCst),
                    usize::from(admitted)
                );
                assert_eq!(
                    host.policy.changes.lock().unwrap().len(),
                    usize::from(admitted)
                );
            }
        });
    }

    #[test]
    fn closed_wire_default_policy_refuses_context_and_returns_unchanged_display_mode() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                stateful_wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "context",
                "ui/update-model-context",
                json!({"content": [{"type": "text", "text": "unapproved"}]}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert!(host.model_context().is_none());
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "display",
                "ui/request-display-mode",
                json!({"mode": "fullscreen"}),
            )
            .await;
            assert_eq!(response["result"], json!({"mode": "inline"}));
            assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Inline));
        });
    }

    #[test]
    fn closed_wire_display_policy_returns_actual_mode_and_enforces_both_negotiated_sets() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                stateful_wire_configuration(),
                state_recording_policy(),
                activation_proof(),
            );
            activate_stateful_wire_host(
                &mut host,
                &mut view,
                &cx,
                Some(json!(["inline", "fullscreen"])),
            )
            .await;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "display",
                "ui/request-display-mode",
                json!({"mode": "fullscreen"}),
            )
            .await;
            assert_eq!(response["result"], json!({"mode": "fullscreen"}));
            assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Fullscreen));
            assert_eq!(
                host.policy.changes.lock().unwrap().as_slice(),
                &[json!({"requested": "fullscreen", "current": "inline"})]
            );

            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "view-excluded",
                "ui/request-display-mode",
                json!({"mode": "pip"}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert_eq!(
                host.policy
                    .entries
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Fullscreen));

            host.policy.display_result = Some(McpAppsDisplayMode::Pip);
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "bad-host-result",
                "ui/request-display-mode",
                json!({"mode": "inline"}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Fullscreen));
            // The rejected result retires its correlation instead of stranding
            // the request ID and poisoning later permitted requests.
            host.policy.display_result = None;
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "bad-host-result",
                "ui/request-display-mode",
                json!({"mode": "inline"}),
            )
            .await;
            assert_eq!(response["result"], json!({"mode": "inline"}));
        });
    }

    #[test]
    fn closed_wire_context_request_cancellation_suppresses_only_its_owned_effect() {
        run_view_operation_deadline_lab(async {
            for matching in [true, false] {
                let cx = Cx::current().unwrap();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
                let mut policy = state_recording_policy();
                policy.context = ContextDecision::YieldOnce;
                let mut host = McpAppsWireHost::new_negotiated(
                    transport,
                    stateful_wire_configuration(),
                    policy,
                    activation_proof(),
                );
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc": "2.0", "id": "context", "method": "ui/update-model-context",
                    "params": {"content": [{"type": "text", "text": "pending"}]}})
                    .to_string(),
                )
                .await
                .unwrap();
                view.send_to_host(
                    &cx,
                    json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": if matching { "context" } else { "other" }}})
                    .to_string(),
                )
                .await
                .unwrap();
                let outcome = host.process_next(&cx).await;
                if matching {
                    outcome.unwrap();
                    assert!(host.model_context().is_none());
                    assert!(host.policy.changes.lock().unwrap().is_empty());
                } else {
                    assert!(matches!(
                        outcome,
                        Err(McpAppsHostError::Bridge(
                            McpAppsBridgeError::UnknownCorrelation
                        ))
                    ));
                    assert!(host.model_context().is_some());
                    assert_eq!(host.policy.changes.lock().unwrap().len(), 1);
                    let response: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    assert_eq!(response["id"], "context");
                    assert_eq!(response["result"], json!({}));
                }
                let response =
                    stateful_wire_request(&mut host, &mut view, &cx, "later", "ping", json!({}))
                        .await;
                assert_eq!(response["result"], json!({}));
            }
        });
    }

    struct FailableWireTransport {
        inner: McpAppsInMemoryWireHostTransport,
        fail: bool,
    }

    impl McpAppsWireBridgeTransport for FailableWireTransport {
        async fn send_to_view(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
            if self.fail {
                return Err(McpAppsHostError::Transport("test send failed".into()));
            }
            self.inner.send_to_view(cx, frame).await
        }

        async fn receive_from_view(&mut self, cx: &Cx) -> Result<String, McpAppsHostError> {
            self.inner.receive_from_view(cx).await
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum WireSendDisposition {
        Complete,
        FailAfterDelivery,
        PendingAfterDelivery,
    }

    struct DeliveredWireTransport {
        inner: McpAppsInMemoryWireHostTransport,
        disposition: WireSendDisposition,
        delivered: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl McpAppsWireBridgeTransport for DeliveredWireTransport {
        async fn send_to_view(&mut self, cx: &Cx, frame: String) -> Result<(), McpAppsHostError> {
            self.inner.send_to_view(cx, frame).await?;
            self.delivered
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.disposition {
                WireSendDisposition::Complete => Ok(()),
                WireSendDisposition::FailAfterDelivery => Err(McpAppsHostError::Transport(
                    "carrier failed after delivery".into(),
                )),
                WireSendDisposition::PendingAfterDelivery => std::future::pending().await,
            }
        }

        async fn receive_from_view(&mut self, cx: &Cx) -> Result<String, McpAppsHostError> {
            self.inner.receive_from_view(cx).await
        }
    }

    #[test]
    fn closed_wire_uncertain_terminal_delivery_fences_committed_effects() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for disposition in [
                WireSendDisposition::Complete,
                WireSendDisposition::FailAfterDelivery,
                WireSendDisposition::PendingAfterDelivery,
            ] {
                for accepted in [false, true] {
                    let cx = Cx::current().unwrap();
                    let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                    let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let mut policy = state_recording_policy();
                    policy.context = if accepted {
                        ContextDecision::Accept
                    } else {
                        ContextDecision::Refuse
                    };
                    let entries = Arc::clone(&policy.entries);
                    let changes = Arc::clone(&policy.changes);
                    let mut host = McpAppsWireHost::new_negotiated(
                        DeliveredWireTransport {
                            inner: transport,
                            disposition: WireSendDisposition::Complete,
                            delivered: Arc::clone(&delivered),
                        },
                        stateful_wire_configuration(),
                        policy,
                        activation_proof(),
                    );
                    activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                    host.transport.disposition = disposition;
                    let request = json!({
                        "jsonrpc": "2.0", "id": "effect", "method": "ui/update-model-context",
                        "params": {"content": [{"type": "text", "text": "committed context"}]}
                    })
                    .to_string();
                    view.send_to_host(&cx, request.clone()).await.unwrap();
                    if disposition == WireSendDisposition::PendingAfterDelivery {
                        let mut sending = Box::pin(host.process_next(&cx));
                        poll_fn(|task| {
                            assert!(sending.as_mut().poll(task).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        // Prove the abandoned future had already published its
                        // terminal frame, not merely started receiving input.
                        assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 2);
                        drop(sending);
                    } else {
                        assert_eq!(
                            host.process_next(&cx).await.is_ok(),
                            disposition == WireSendDisposition::Complete
                        );
                    }
                    let response: Value =
                        serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                    assert_eq!(response["id"], "effect");
                    assert_eq!(response.get("result").is_some(), accepted);
                    assert_eq!(response.get("error").is_some(), !accepted);
                    assert_eq!(entries.load(std::sync::atomic::Ordering::SeqCst), 1);
                    assert_eq!(changes.lock().unwrap().len(), usize::from(accepted));
                    if disposition == WireSendDisposition::Complete {
                        assert_eq!(
                            stateful_wire_request(
                                &mut host,
                                &mut view,
                                &cx,
                                "effect",
                                "ping",
                                json!({}),
                            )
                            .await["result"],
                            json!({})
                        );
                        assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                    } else {
                        assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
                        view.send_to_host(&cx, request).await.unwrap();
                        assert!(host.process_next(&cx).await.is_err());
                        assert!(
                            host.send_notification(&cx, McpAppsHostNotification::ToolsListChanged)
                                .await
                                .is_err()
                        );
                    }
                    assert_eq!(entries.load(std::sync::atomic::Ordering::SeqCst), 1);
                    assert_eq!(changes.lock().unwrap().len(), usize::from(accepted));
                }
            }
        });
    }

    #[test]
    fn closed_wire_uncertain_notification_delivery_fences_host_context() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for disposition in [
                WireSendDisposition::Complete,
                WireSendDisposition::FailAfterDelivery,
                WireSendDisposition::PendingAfterDelivery,
            ] {
                let cx = Cx::current().unwrap();
                let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut host = McpAppsWireHost::new_negotiated(
                    DeliveredWireTransport {
                        inner: transport,
                        disposition: WireSendDisposition::Complete,
                        delivered: Arc::clone(&delivered),
                    },
                    stateful_wire_configuration(),
                    WirePolicy,
                    activation_proof(),
                );
                activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                // A local encoding refusal has not touched the carrier and
                // must leave the View usable.
                assert!(
                    host.send_notification(
                        &cx,
                        McpAppsHostNotification::ToolCancelled {
                            reason: Some(
                                "x".repeat(fastmcp_protocol::MAX_MCP_APPS_BRIDGE_TEXT_BYTES + 1,)
                            ),
                        },
                    )
                    .await
                    .is_err()
                );
                assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 1);

                let notification =
                    McpAppsHostNotification::HostContextChanged(McpAppsHostContext {
                        display_mode: Some(McpAppsDisplayMode::Fullscreen),
                        available_display_modes: vec![
                            McpAppsDisplayMode::Fullscreen,
                            McpAppsDisplayMode::Pip,
                        ],
                        locale: None,
                    });
                host.transport.disposition = disposition;
                if disposition == WireSendDisposition::PendingAfterDelivery {
                    let mut sending = Box::pin(host.send_notification(&cx, notification.clone()));
                    poll_fn(|task| {
                        assert!(sending.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 2);
                    drop(sending);
                } else {
                    assert_eq!(
                        host.send_notification(&cx, notification.clone())
                            .await
                            .is_ok(),
                        disposition == WireSendDisposition::Complete
                    );
                }
                let response: Value =
                    serde_json::from_str(&view.receive_from_host(&cx).await.unwrap()).unwrap();
                assert!(response.get("id").is_none());
                assert_eq!(response["params"]["displayMode"], "fullscreen");
                if disposition == WireSendDisposition::Complete {
                    assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Fullscreen));
                    assert_eq!(host.state.host_context.locale.as_deref(), Some("en-US"));
                    assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
                } else {
                    assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
                    assert_eq!(host.display_mode(), None);
                    assert_eq!(
                        host.state.host_context.display_mode,
                        Some(McpAppsDisplayMode::Inline)
                    );
                    host.transport.disposition = WireSendDisposition::Complete;
                    assert!(host.send_notification(&cx, notification).await.is_err());
                    assert!(host.process_next(&cx).await.is_err());
                    assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 2);
                }
            }
        });
    }

    #[test]
    fn closed_wire_host_context_notification_commits_partial_state_only_after_send() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                FailableWireTransport {
                    inner: transport,
                    fail: false,
                },
                stateful_wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
            let notification = McpAppsHostNotification::HostContextChanged(McpAppsHostContext {
                display_mode: Some(McpAppsDisplayMode::Fullscreen),
                available_display_modes: vec![
                    McpAppsDisplayMode::Fullscreen,
                    McpAppsDisplayMode::Pip,
                ],
                locale: None,
            });
            host.send_notification(&cx, notification).await.unwrap();
            let _ = view.receive_from_host(&cx).await.unwrap();
            assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Fullscreen));
            assert_eq!(host.state.host_context.locale.as_deref(), Some("en-US"));
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "declined",
                "ui/request-display-mode",
                json!({"mode": "pip"}),
            )
            .await;
            assert_eq!(response["result"], json!({"mode": "fullscreen"}));
            let response = stateful_wire_request(
                &mut host,
                &mut view,
                &cx,
                "withdrawn",
                "ui/request-display-mode",
                json!({"mode": "inline"}),
            )
            .await;
            assert!(response.get("error").is_some());
            assert_eq!(host.display_mode(), Some(McpAppsDisplayMode::Fullscreen));
        });
    }

    #[test]
    fn closed_wire_effect_and_forwarding_capabilities_refuse_before_callback() {
        block_on(async {
            for (capability, method, params) in [
                (
                    "openLinks",
                    "ui/open-link",
                    json!({"url": "https://example.com/"}),
                ),
                (
                    "message",
                    "ui/message",
                    json!({"role": "user", "content": [{"type": "text", "text": "hello"}]}),
                ),
                (
                    "serverTools",
                    "tools/call",
                    json!({"name": "weather", "arguments": {}}),
                ),
                ("serverResources", "resources/list", json!({})),
            ] {
                for permitted in [true, false] {
                    let cx = Cx::for_testing();
                    let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
                    let configuration = stateful_wire_configuration();
                    let mut advertised =
                        serde_json::to_value(&configuration.host_capabilities).unwrap();
                    if !permitted {
                        advertised.as_object_mut().unwrap().remove(capability);
                    }
                    let mut policy = state_recording_policy();
                    policy.advertised = Some(serde_json::from_value(advertised).unwrap());
                    let mut host = McpAppsWireHost::new_negotiated(
                        transport,
                        configuration,
                        policy,
                        activation_proof(),
                    );
                    host.bind_server_catalogs(catalog_binding(), true).unwrap();
                    activate_stateful_wire_host(&mut host, &mut view, &cx, None).await;
                    let response = stateful_wire_request(
                        &mut host,
                        &mut view,
                        &cx,
                        "operation",
                        method,
                        params.clone(),
                    )
                    .await;
                    assert_eq!(
                        response.get("result").is_some(),
                        permitted,
                        "{method}: {response}"
                    );
                    assert_eq!(
                        host.policy
                            .entries
                            .load(std::sync::atomic::Ordering::SeqCst),
                        usize::from(permitted)
                    );
                    assert_eq!(
                        host.policy.changes.lock().unwrap().len(),
                        usize::from(permitted)
                    );
                }
            }
        });
    }

    #[test]
    fn closed_wire_admission_commits_initialize_and_forwards_a_reused_method() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            host.bind_server_catalogs(catalog_binding(), true).unwrap();
            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "method": "ui/initialize",
                    "params": {
                        "appInfo": {"name": "view", "version": "1"},
                        "appCapabilities": {},
                        "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION
                    }
                })
                .to_string(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            let initialize = view.receive_from_host(&cx).await.unwrap();
            assert!(matches!(
                McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::HostToView, &initialize),
                Ok(McpAppsJsonRpcEnvelope::Response { id: McpAppsJsonRpcRequestId::String(id), .. }) if id == "initialize"
            ));
            assert_eq!(
                host.lifecycle(),
                McpAppsBridgeLifecycle::AwaitingInitialized
            );

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"ui/notifications/initialized"}"#.into(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);

            for id in [0_u64, 0_u64] {
                view.send_to_host(
                    &cx,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "resources/list",
                        "params": {}
                    })
                    .to_string(),
                )
                .await
                .unwrap();
                host.process_next(&cx).await.unwrap();
                let response = view.receive_from_host(&cx).await.unwrap();
                let response: Value = serde_json::from_str(&response).unwrap();
                assert_eq!(
                    response["result"],
                    catalog_page(McpAppsRoutedMethod::ResourcesList, None)
                );
            }

            host.begin_teardown(&cx).await.unwrap();
            let teardown = view.receive_from_host(&cx).await.unwrap();
            let McpAppsJsonRpcEnvelope::Request { id, .. } =
                McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::HostToView, &teardown)
                    .unwrap()
            else {
                panic!("Host teardown must be a closed request envelope");
            };
            view.send_to_host(
                &cx,
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {}
                }))
                .unwrap(),
            )
            .await
            .unwrap();
            host.process_next(&cx).await.unwrap();
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Closed);
        });
    }

    #[test]
    fn closed_wire_one_variable_invalid_list_cursor_is_rejected_before_forwarding() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            host.admission = active_wire_admission();
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","id":"bad","method":"resources/list","params":{"cursor":1}}"#
                    .into(),
            )
            .await
            .unwrap();
            assert!(matches!(
                host.process_next(&cx).await,
                Err(McpAppsHostError::Bridge(McpAppsBridgeError::InvalidParams))
            ));
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);
        });
    }

    #[test]
    fn closed_wire_host_request_initiation_binds_matching_progress_before_completion() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                ControlRecordingWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );
            host.admission = active_wire_admission();
            let token = McpAppsJsonRpcRequestId::string("host-progress".to_owned())
                .expect("bounded progress token");
            let request_id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    Some(token.clone()),
                )
                .await
                .expect("active Host may initiate a View ping");
            let request = view
                .receive_from_host(&cx)
                .await
                .expect("View receives the Host request");
            assert!(matches!(
                McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::HostToView, &request),
                Ok(McpAppsJsonRpcEnvelope::Request {
                    id,
                    method: McpAppsRoutedMethod::Ping,
                    progress_token: Some(progress_token),
                    ..
                }) if id == request_id && progress_token == token
            ));

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"host-progress","progress":1.0}}"#
                    .to_owned(),
            )
            .await
            .expect("View progress reaches Host");
            host.process_next(&cx)
                .await
                .expect("bound View progress is delivered to the policy");
            assert_eq!(
                events.lock().expect("test policy events lock").as_slice(),
                ["progress:Number(1)"],
                "the progress disposition must select the Host-owned request ID"
            );

            view.send_to_host(
                &cx,
                serde_json::json!({"jsonrpc": "2.0", "id": request_id, "result": {}}).to_string(),
            )
            .await
            .expect("View response reaches Host");
            host.process_next(&cx)
                .await
                .expect("matching View response completes the Host request");
        });
    }

    #[test]
    fn closed_wire_public_host_notifications_emit_and_release_only_their_bound_request() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(16);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            host.admission = active_wire_admission();

            let view_request_id = McpAppsJsonRpcRequestId::string("view-request".to_owned())
                .expect("bounded View request ID");
            let progress_token = McpAppsJsonRpcRequestId::string("view-progress".to_owned())
                .expect("bounded View progress token");
            host.admission
                .admit_request(
                    McpAppsBridgeDirection::ViewToHost,
                    view_request_id,
                    McpAppsRoutedMethod::ToolsCall,
                    Some(progress_token),
                )
                .expect("test View request is live before Host progress");
            let host_request_id = McpAppsJsonRpcRequestId::new(1).expect("safe Host request ID");
            host.admission
                .admit_request(
                    McpAppsBridgeDirection::HostToView,
                    host_request_id.clone(),
                    McpAppsRoutedMethod::ToolsCall,
                    None,
                )
                .expect("test Host request is live before Host cancellation");

            let result = McpAppsToolResult::try_new(Vec::new(), false, None)
                .expect("empty tool result remains a valid Apps notification");
            let notifications = [
                McpAppsHostNotification::ToolInputPartial { arguments: None },
                McpAppsHostNotification::ToolInput { arguments: None },
                McpAppsHostNotification::ToolResult(result),
                McpAppsHostNotification::ToolCancelled { reason: None },
                McpAppsHostNotification::HostContextChanged(McpAppsHostContext::default()),
                McpAppsHostNotification::ToolsListChanged,
                McpAppsHostNotification::ResourcesListChanged,
                McpAppsHostNotification::PromptsListChanged,
                McpAppsHostNotification::Progress(McpAppsProgressNotification {
                    progress_token: json!("view-progress"),
                    progress: 1.0,
                    total: None,
                }),
                McpAppsHostNotification::Cancelled(
                    fastmcp_protocol::McpAppsCancelledNotification {
                        request_id: Some(request_id(1)),
                        reason: None,
                    },
                ),
            ];
            let expected_methods = [
                McpAppsRoutedMethod::ToolInputPartial,
                McpAppsRoutedMethod::ToolInput,
                McpAppsRoutedMethod::ToolResult,
                McpAppsRoutedMethod::ToolCancelled,
                McpAppsRoutedMethod::HostContextChanged,
                McpAppsRoutedMethod::ToolsListChanged,
                McpAppsRoutedMethod::ResourcesListChanged,
                McpAppsRoutedMethod::PromptsListChanged,
                McpAppsRoutedMethod::Progress,
                McpAppsRoutedMethod::Cancelled,
            ];
            for (notification, expected_method) in notifications.into_iter().zip(expected_methods) {
                host.send_notification(&cx, notification)
                    .await
                    .expect("the active public Host emits every supported notification");
                let frame = view
                    .receive_from_host(&cx)
                    .await
                    .expect("View receives the emitted notification");
                assert!(matches!(
                    McpAppsJsonRpcEnvelope::decode(McpAppsBridgeDirection::HostToView, &frame),
                    Ok(McpAppsJsonRpcEnvelope::Notification { method, .. }) if method == expected_method
                ));
            }
            assert_eq!(
                host.admission
                    .complete_error(McpAppsBridgeDirection::HostToView, &host_request_id),
                Err(McpAppsBridgeError::UnknownCorrelation),
                "only the bound Host request is released after its cancellation frame commits"
            );

            let (transport, _view) = mcp_apps_in_memory_wire_pair(1);
            let mut inactive_host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                WirePolicy,
                activation_proof(),
            );
            assert!(matches!(
                inactive_host
                    .send_notification(&cx, McpAppsHostNotification::ToolsListChanged)
                    .await,
                Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::InvalidLifecycle
                ))
            ));
        });
    }

    #[test]
    fn closed_wire_process_next_cancels_a_yielding_view_request_without_a_response() {
        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                YieldOnceCancellationWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );

            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "method": "ui/initialize",
                    "params": {
                        "appInfo": {"name": "view", "version": "1"},
                        "appCapabilities": {},
                        "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION,
                    },
                })
                .to_string(),
            )
            .await
            .expect("View initialize reaches the public Host runtime");
            host.process_next(&cx)
                .await
                .expect("Host commits initialize response");
            let _ = view
                .receive_from_host(&cx)
                .await
                .expect("View receives initialize response");
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"ui/notifications/initialized"}"#.to_owned(),
            )
            .await
            .expect("View initialized notification reaches Host");
            host.process_next(&cx)
                .await
                .expect("Host becomes active through the public lifecycle");
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","id":"view-call","method":"tools/call","params":{"name":"weather","arguments":{}}}"#
                    .to_owned(),
            )
            .await
            .expect("View request reaches Host");
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"view-call"}}"#
                    .to_owned(),
            )
            .await
            .expect("matching View cancellation reaches the same live runtime");
            host.process_next(&cx)
                .await
                .expect("process_next receives cancellation while request policy work is live");
            assert_eq!(
                events.lock().expect("test policy events lock").as_slice(),
                ["cancelled:String(\"view-call\")"]
            );

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","id":"after-cancel","method":"ping","params":{}}"#.to_owned(),
            )
            .await
            .expect("View sends a later request after cancellation");
            host.process_next(&cx)
                .await
                .expect("Host remains usable after cancellation");
            assert!(matches!(
                McpAppsJsonRpcEnvelope::decode(
                    McpAppsBridgeDirection::HostToView,
                    &view
                        .receive_from_host(&cx)
                        .await
                        .expect("the first post-cancel response is available"),
                ),
                Ok(McpAppsJsonRpcEnvelope::Response {
                    id: McpAppsJsonRpcRequestId::String(id),
                    result,
                }) if id == "after-cancel" && result == json!({})
            ));
        });
    }

    #[test]
    fn closed_wire_sync_cancellation_hook_releases_never_returning_view_request() {
        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                NeverReturnsCancellationWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );

            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "method": "ui/initialize",
                    "params": {
                        "appInfo": {"name": "view", "version": "1"},
                        "appCapabilities": {},
                        "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION,
                    },
                })
                .to_string(),
            )
            .await
            .expect("View initialize reaches the public Host runtime");
            host.process_next(&cx)
                .await
                .expect("Host commits initialize response");
            let _ = view
                .receive_from_host(&cx)
                .await
                .expect("View receives initialize response");
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"ui/notifications/initialized"}"#.to_owned(),
            )
            .await
            .expect("View initialized notification reaches Host");
            host.process_next(&cx)
                .await
                .expect("Host becomes active through the public lifecycle");
            assert_eq!(host.lifecycle(), McpAppsBridgeLifecycle::Active);

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","id":"view-call","method":"tools/call","params":{"name":"weather","arguments":{}}}"#
                    .to_owned(),
            )
            .await
            .expect("View request reaches Host");
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"view-call"}}"#
                    .to_owned(),
            )
            .await
            .expect("matching View cancellation reaches the never-returning policy");
            host.process_next(&cx)
                .await
                .expect("matching cancellation drops the never-returning request before commit");
            assert_eq!(
                events.lock().expect("test policy events lock").as_slice(),
                ["cancelled:String(\"view-call\")"]
            );

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","id":"after-cancel","method":"ping","params":{}}"#.to_owned(),
            )
            .await
            .expect("View sends a later request after cancellation");
            host.process_next(&cx)
                .await
                .expect("Host remains processable after dropping non-cooperative policy work");
            assert!(matches!(
                McpAppsJsonRpcEnvelope::decode(
                    McpAppsBridgeDirection::HostToView,
                    &view
                        .receive_from_host(&cx)
                        .await
                        .expect("the post-cancel response is available"),
                ),
                Ok(McpAppsJsonRpcEnvelope::Response {
                    id: McpAppsJsonRpcRequestId::String(id),
                    result,
                }) if id == "after-cancel" && result == json!({})
            ));
        });
    }

    #[test]
    fn closed_wire_one_variable_wrong_cancellation_preserves_a_yielding_view_request() {
        run_view_operation_deadline_lab(async {
            let cx = Cx::current().unwrap();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                YieldOnceCancellationWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );

            view.send_to_host(
                &cx,
                json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "method": "ui/initialize",
                    "params": {
                        "appInfo": {"name": "view", "version": "1"},
                        "appCapabilities": {},
                        "protocolVersion": MCP_APPS_HOST_VIEW_PROTOCOL_VERSION,
                    },
                })
                .to_string(),
            )
            .await
            .expect("View initialize reaches the public Host runtime");
            host.process_next(&cx)
                .await
                .expect("Host commits initialize response");
            let _ = view
                .receive_from_host(&cx)
                .await
                .expect("View receives initialize response");
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"ui/notifications/initialized"}"#.to_owned(),
            )
            .await
            .expect("View initialized notification reaches Host");
            host.process_next(&cx)
                .await
                .expect("Host becomes active through the public lifecycle");

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","id":"view-call","method":"tools/call","params":{"name":"weather","arguments":{}}}"#
                    .to_owned(),
            )
            .await
            .expect("View request reaches Host");
            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"other-call"}}"#
                    .to_owned(),
            )
            .await
            .expect("only the cancellation request ID changes");
            assert!(matches!(
                host.process_next(&cx).await,
                Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::UnknownCorrelation
                ))
            ));
            assert!(events.lock().expect("test policy events lock").is_empty());
            assert!(matches!(
                McpAppsJsonRpcEnvelope::decode(
                    McpAppsBridgeDirection::HostToView,
                    &view
                        .receive_from_host(&cx)
                        .await
                        .expect("the preserved request still receives its response"),
                ),
                Ok(McpAppsJsonRpcEnvelope::Response {
                    id: McpAppsJsonRpcRequestId::String(id),
                    result,
                }) if id == "view-call" && result == json!({"forwarded": true})
            ));
        });
    }

    #[test]
    fn closed_wire_one_variable_wrong_progress_token_preserves_the_host_request() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(8);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                ControlRecordingWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );
            host.admission = active_wire_admission();
            let request_id = host
                .send_host_request(
                    &cx,
                    McpAppsHostRequest::Ping(fastmcp_protocol::McpAppsPingParams::default()),
                    Some(
                        McpAppsJsonRpcRequestId::string("host-progress".to_owned())
                            .expect("bounded progress token"),
                    ),
                )
                .await
                .expect("active Host may initiate a View ping");
            let _ = view
                .receive_from_host(&cx)
                .await
                .expect("View receives the Host request");

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"other-progress","progress":1.0}}"#
                    .to_owned(),
            )
            .await
            .expect("near-identical View progress reaches Host");
            assert!(matches!(
                host.process_next(&cx).await,
                Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::UnknownProgressToken
                ))
            ));
            assert!(events.lock().expect("test policy events lock").is_empty());

            view.send_to_host(
                &cx,
                serde_json::json!({"jsonrpc": "2.0", "id": request_id, "result": {}}).to_string(),
            )
            .await
            .expect("matching View response reaches Host");
            host.process_next(&cx)
                .await
                .expect("wrong progress cannot complete the Host request");
        });
    }

    #[test]
    fn closed_wire_cancelled_control_releases_only_the_bound_view_request() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                ControlRecordingWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );
            host.admission = active_wire_admission();
            let request_id = McpAppsJsonRpcRequestId::string("view-call".to_owned())
                .expect("bounded View request ID");
            host.admission
                .admit_request(
                    McpAppsBridgeDirection::ViewToHost,
                    request_id.clone(),
                    McpAppsRoutedMethod::ToolsCall,
                    None,
                )
                .expect("test View request is live before its cancellation");

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"view-call"}}"#
                    .to_owned(),
            )
            .await
            .expect("View cancellation reaches Host");
            host.process_next(&cx)
                .await
                .expect("bound cancellation reaches policy and releases the request");

            assert_eq!(
                events.lock().expect("test policy events lock").as_slice(),
                ["cancelled:String(\"view-call\")"]
            );
            assert_eq!(
                host.admission
                    .complete_error(McpAppsBridgeDirection::ViewToHost, &request_id),
                Err(McpAppsBridgeError::UnknownCorrelation),
                "a bound cancellation must release its exact live correlation"
            );
        });
    }

    #[test]
    fn closed_wire_one_variable_wrong_cancelled_id_preserves_the_live_request() {
        block_on(async {
            let cx = Cx::for_testing();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                wire_configuration(),
                ControlRecordingWirePolicy {
                    events: Arc::clone(&events),
                },
                activation_proof(),
            );
            host.admission = active_wire_admission();
            let request_id = McpAppsJsonRpcRequestId::string("view-call".to_owned())
                .expect("bounded View request ID");
            host.admission
                .admit_request(
                    McpAppsBridgeDirection::ViewToHost,
                    request_id.clone(),
                    McpAppsRoutedMethod::ToolsCall,
                    None,
                )
                .expect("test View request is live before the near-identical control");

            view.send_to_host(
                &cx,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"other-call"}}"#
                    .to_owned(),
            )
            .await
            .expect("near-identical cancellation reaches Host");
            assert!(matches!(
                host.process_next(&cx).await,
                Err(McpAppsHostError::Bridge(
                    McpAppsBridgeError::UnknownCorrelation
                ))
            ));
            assert!(events.lock().expect("test policy events lock").is_empty());
            host.admission
                .complete_error(McpAppsBridgeDirection::ViewToHost, &request_id)
                .expect("the unmatched control preserves the original correlation");
        });
    }

    #[test]
    fn wire_host_configuration_initialize_result_delegation_positive_and_planted_negative() {
        struct DelegatingInitPolicy {
            tamper_protocol_version: bool,
        }

        #[allow(
            clippy::unused_async_trait_impl,
            reason = "McpAppsWireHostPolicy::initialize is async even for immediate embedder delegation"
        )]
        impl McpAppsWireHostPolicy for DelegatingInitPolicy {
            async fn initialize(
                &mut self,
                _params: &McpAppsPinnedInitializeParams,
                configuration: &McpAppsWireHostConfiguration,
            ) -> McpAppsPinnedInitializeResult {
                let mut response = configuration.initialize_result();
                response.host_capabilities.logging =
                    Some(fastmcp_protocol::mcp_apps_bridge::McpAppsCapabilityMarker {});
                if self.tamper_protocol_version {
                    response.protocol_version = "1999-01-01".to_owned();
                }
                response
            }

            async fn dispatch_reused_request(
                &mut self,
                _cx: &Cx,
                _cancellation: &McpRequestCancellation,
                _method: McpAppsRoutedMethod,
                _params: Option<Value>,
            ) -> Result<Value, McpAppsHostError> {
                Err(wire_policy_denied())
            }
        }

        let init_frame = r#"{"jsonrpc":"2.0","id":"init-1","method":"ui/initialize","params":{"appInfo":{"name":"view","version":"1"},"appCapabilities":{},"protocolVersion":"2026-01-26"}}"#;

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("caller-owned current-thread runtime");
        runtime.block_on(async {
            let cx = Cx::current().expect("current runtime Cx");

            // POSITIVE: external policy delegates to `configuration.initialize_result()`
            // and augments an allowed host capability; Host accepts and commits state.
            let config = wire_configuration();
            let (transport, mut view) = mcp_apps_in_memory_wire_pair(4);
            let mut host = McpAppsWireHost::new_negotiated(
                transport,
                config.clone(),
                DelegatingInitPolicy {
                    tamper_protocol_version: false,
                },
                activation_proof(),
            );
            view.send_to_host(&cx, init_frame.to_owned())
                .await
                .expect("View ui/initialize reaches Host");
            host.process_next(&cx)
                .await
                .expect("delegated ui/initialize completes cleanly");

            let raw_reply = view
                .receive_from_host(&cx)
                .await
                .expect("View receives ui/initialize response");
            let reply: Value = serde_json::from_str(&raw_reply).expect("valid JSON-RPC frame");
            assert_eq!(reply["id"], json!("init-1"));
            assert!(
                reply.get("error").is_none(),
                "delegated initialize must return result, got {reply}"
            );
            assert_eq!(
                reply["result"]["protocolVersion"],
                json!(MCP_APPS_HOST_VIEW_PROTOCOL_VERSION)
            );
            assert_eq!(
                reply["result"]["hostInfo"]["name"],
                json!(config.host_info.name)
            );
            assert_eq!(reply["result"]["hostCapabilities"]["logging"], json!({}));
            assert_eq!(
                host.state
                    .capabilities
                    .as_ref()
                    .and_then(|caps| caps.logging.as_ref()),
                Some(&fastmcp_protocol::mcp_apps_bridge::McpAppsCapabilityMarker {}),
                "Host must commit delegated + augmented capabilities"
            );

            // NEAR-IDENTICAL PLANTED NEGATIVE (RH-5): identical delegation differing
            // ONLY in a forbidden protocolVersion mutation is rejected by wire
            // validation, returns an error frame, and leaves Host state uncommitted.
            let (neg_transport, mut neg_view) = mcp_apps_in_memory_wire_pair(4);
            let mut neg_host = McpAppsWireHost::new_negotiated(
                neg_transport,
                config,
                DelegatingInitPolicy {
                    tamper_protocol_version: true,
                },
                activation_proof(),
            );
            neg_view
                .send_to_host(&cx, init_frame.to_owned())
                .await
                .expect("View ui/initialize reaches negative Host");
            neg_host
                .process_next(&cx)
                .await
                .expect("negative Host replies with sanitized bridge error frame");

            let neg_raw_reply = neg_view
                .receive_from_host(&cx)
                .await
                .expect("View receives error frame");
            let neg_reply: Value =
                serde_json::from_str(&neg_raw_reply).expect("valid JSON-RPC error frame");
            assert_eq!(neg_reply["id"], json!("init-1"));
            assert!(
                neg_reply.get("result").is_none(),
                "tampered protocolVersion must never return a result: {neg_reply}"
            );
            assert!(
                neg_reply.get("error").is_some(),
                "tampered protocolVersion must return a JSON-RPC error: {neg_reply}"
            );
            assert!(
                neg_host.state.capabilities.is_none(),
                "rejected initialize must leave Host capabilities uncommitted"
            );
        });
    }

    fn active_wire_admission() -> McpAppsBridgeAdmission {
        let mut admission = activation_proof().admission();
        let initialize = r#"{"jsonrpc":"2.0","id":"init","method":"ui/initialize","params":{"appInfo":{"name":"view","version":"1"},"appCapabilities":{},"protocolVersion":"2026-01-26"}}"#;
        admission
            .decode_and_admit(McpAppsBridgeDirection::ViewToHost, initialize)
            .unwrap();
        admission.initialization_response_committed().unwrap();
        admission
            .decode_and_admit(
                McpAppsBridgeDirection::ViewToHost,
                r#"{"jsonrpc":"2.0","method":"ui/notifications/initialized"}"#,
            )
            .unwrap();
        admission
    }

    #[test]
    fn html5ever_view_html_admission_positive_and_planted_negatives() {
        let valid_html = "<!doctype html><html><head><meta charset=\"utf-8\">\
            <title>View</title><style>.a > .b {}</style></head>\
            <body><main>view</main><textarea><base href=\"https://inert.example/\"></textarea>\
            <iframe src=\"https://maps.example\">fallback</iframe>\
            <script>const less = 3 < 4;</script></body></html>";

        // Positive: exact MCP Apps HTML MIME type + valid HTML5 body passes.
        let admitted = admit_mcp_apps_view_html(Some(MCP_APPS_HTML_MIME_TYPE), valid_html)
            .expect("valid MCP Apps View HTML must be admitted");
        assert_eq!(admitted, valid_html);

        // Positive: a valid >16 KiB document with `<script>` straddling the chunk boundary passes.
        let boundary_pad = "a".repeat(VIEW_HTML_TOKENIZE_CHUNK_BYTES - 3);
        let chunk_straddling =
            format!("<main>{boundary_pad}</main><script>const x = 1 < 2;</script>");
        validate_mcp_apps_view_html(&chunk_straddling)
            .expect("chunk-straddling valid View HTML5 document must pass");

        // Near-identical planted negatives (RH-5):
        assert!(matches!(
            admit_mcp_apps_view_html(Some("text/html"), valid_html),
            Err(McpAppsHostError::InvalidViewHtml(
                McpAppsViewHtmlError::InvalidMimeType
            ))
        ));
        assert!(matches!(
            admit_mcp_apps_view_html(None, valid_html),
            Err(McpAppsHostError::InvalidViewHtml(
                McpAppsViewHtmlError::InvalidMimeType
            ))
        ));
        assert_eq!(
            validate_mcp_apps_view_html("  \n "),
            Err(McpAppsViewHtmlError::EmptyDocument)
        );
        assert_eq!(
            validate_mcp_apps_view_html("<main>\0</main>"),
            Err(McpAppsViewHtmlError::ContainsNullByte)
        );
        assert_eq!(
            validate_mcp_apps_view_html("<BASE href=\"https://evil.example/\"><main>x</main>"),
            Err(McpAppsViewHtmlError::ForbiddenBaseElement)
        );
        assert_eq!(
            validate_mcp_apps_view_html(
                "<meta http-equiv=\"content-security-policy\" content=\"default-src *\">\
                 <main>x</main>"
            ),
            Err(McpAppsViewHtmlError::ForbiddenMetaHttpEquiv)
        );
        assert_eq!(
            validate_mcp_apps_view_html(
                "<meta http-equiv=\"REFRESH\" content=\"0;url=https://evil.example\"><main>x</main>"
            ),
            Err(McpAppsViewHtmlError::ForbiddenMetaHttpEquiv)
        );
        for truncated in [
            "<main><!-- unterminated comment",
            "<style>body { color: red;",
            "<script/>alert(1)",
            "<style/>body {}",
            "<textarea/>unclosed",
            "<title/>unclosed",
            "<iframe>unclosed",
            "<plaintext>rest",
        ] {
            assert_eq!(
                validate_mcp_apps_view_html(truncated),
                Err(McpAppsViewHtmlError::TruncatedSyntax),
                "expected TruncatedSyntax for {truncated:?}"
            );
        }
        let token_bomb = "<a>".repeat(MAX_MCP_APPS_VIEW_HTML_TOKENS + 1);
        assert_eq!(
            validate_mcp_apps_view_html(&token_bomb),
            Err(McpAppsViewHtmlError::ExceedsTokenLimit)
        );
        let oversized = "x".repeat(MAX_MCP_APPS_VIEW_HTML_BYTES + 1);
        assert_eq!(
            validate_mcp_apps_view_html(&oversized),
            Err(McpAppsViewHtmlError::ExceedsByteLimit)
        );
    }
}
