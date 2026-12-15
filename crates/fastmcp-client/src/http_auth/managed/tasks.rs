//! Official Tasks operations over the managed OAuth transport.
//!
//! Each operation first discovers the exact resource using the same access
//! credential that will authenticate its Task POST. Discovery is deliberately
//! not cached: credential renewal or a different principal cannot inherit an
//! earlier advertisement. There is no retry of a task-creating or mutating POST.
//! The existing protocol codecs, Tasks negotiation, input ledger and managed
//! native SSE framing remain the authorities for their respective layers.

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::types::Time;
use fastmcp_core::McpRequestCancellation;
use fastmcp_protocol::common_types::ExactNonNegativeJsonNumber;
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::tasks_extension::{
    CancelTaskParams, CancelTaskResult, GetTaskParams, GetTaskResult, TASK_CANCEL, TASK_GET,
    TASK_UPDATE, TASKS_EXTENSION, Task, TaskId, TaskInputLedger, TaskInputResponses,
    TaskMethodRequest, TaskRequestMeta, UpdateTaskParams, UpdateTaskResult,
};
use fastmcp_protocol::{
    AdmittedJsonRpcEnvelope, CoreRequest, CoreResult, ExtensionDirection,
    FINAL_CLIENT_CAPABILITIES_META_KEY, FINAL_PROTOCOL_VERSION, FinalCoreResult, FinalRequestMeta,
    JsonInteger, JsonRpcMessage, JsonRpcResponse, RequestId, ServerDiscoverResult,
    ServerNotification,
};
use serde_json::Value;

use super::{
    MAX_MANAGED_MCP_MESSAGE_BYTES, ManagedOAuthResponse, ManagedOAuthSession,
    ManagedOAuthSseStream, OAuthCredentialSnapshot, OAuthSessionError, deadline_after,
};
use crate::http_auth::rpc::{HttpNotificationOptions, ManagedCoreError, admit_http_notification};
use crate::http_executor::parameter_headers::{ReviewedToolHeaders, ToolHeaderDispatchError};
use crate::http_executor::{ModernHttpRequest, ModernHttpResponseKind};
use crate::sse::SseLimits;

/// Opt-in bounded Task polling and host input resolution.
pub mod driver;
/// Credential-bound tool continuations that may complete or create a Task.
pub mod interaction;
/// Notification-driven multi-task observation with authenticated reconciliation.
pub mod watch;

/// Independent wire and lifetime bounds for discovery plus one Task operation.
/// Native HTTP body/idle bounds still apply and may be tighter. Record count
/// includes the terminal; it bounds total streamed work without collecting it.
/// Requests and individual JSON-RPC frames default to 8 MiB, matching ordinary
/// MCP calls. Encoded results retain the protocol's independent 6 MiB limit.
#[derive(Clone, Copy, Debug)]
pub struct ManagedTasksLimits {
    request_bytes: usize,
    frame_bytes: usize,
    records: usize,
    timeout: Duration,
}

impl Default for ManagedTasksLimits {
    fn default() -> Self {
        Self {
            request_bytes: MAX_MANAGED_MCP_MESSAGE_BYTES,
            frame_bytes: MAX_MANAGED_MCP_MESSAGE_BYTES,
            records: 64,
            timeout: Duration::from_secs(120),
        }
    }
}

impl ManagedTasksLimits {
    /// Selects smaller request/frame budgets up to the ordinary 8 MiB MCP
    /// message ceiling. `frame_bytes` counts the JSON-RPC payload, independently
    /// of SSE field prefixes and line endings. Limits apply equally to JSON and
    /// SSE responses and never accumulate a whole notification stream.
    pub fn new(
        request_bytes: usize,
        frame_bytes: usize,
        records: usize,
        timeout: Duration,
    ) -> Result<Self, ManagedTasksError> {
        if !(1..=MAX_MANAGED_MCP_MESSAGE_BYTES).contains(&request_bytes)
            || !(1..=MAX_MANAGED_MCP_MESSAGE_BYTES).contains(&frame_bytes)
            || !(1..=1024).contains(&records)
            || timeout.is_zero()
            || timeout > Duration::from_mins(15)
        {
            return Err(ManagedTasksError::InvalidLimits);
        }
        Ok(Self {
            request_bytes,
            frame_bytes,
            records,
            timeout,
        })
    }
}

/// Distinct correlation identities for the discovery and operation POSTs.
/// Neither value is a task ID, idempotency key or authority to replay a POST.
#[derive(Clone, Debug)]
pub struct ManagedTaskRequestIds {
    discovery: RequestId,
    operation: RequestId,
}

impl ManagedTaskRequestIds {
    pub fn new(discovery: RequestId, operation: RequestId) -> Result<Self, ManagedTasksError> {
        discovery
            .validate()
            .map_err(|_| ManagedTasksError::InvalidRequest)?;
        operation
            .validate()
            .map_err(|_| ManagedTasksError::InvalidRequest)?;
        if discovery.correlates_with(&operation) {
            return Err(ManagedTasksError::InvalidRequest);
        }
        Ok(Self {
            discovery,
            operation,
        })
    }
}

/// Typed operations. Tool calls may complete immediately, request input, or
/// return a Task; Tasks negotiation does not force the server to create one.
/// A task update takes a previously observed input-required snapshot. The
/// server remains responsible for current ownership and stale-state checks.
pub enum ManagedTaskRequest {
    CallTool {
        name: String,
        arguments: Option<Value>,
    },
    Get(TaskId),
    Update {
        task: Box<Task>,
        input_responses: TaskInputResponses,
    },
    Cancel(TaskId),
}

/// Sanitized failures, excluding peer messages, input answers and task IDs.
#[derive(Debug)]
pub enum ManagedTasksError {
    InvalidLimits,
    InvalidRequest,
    RequestTooLarge,
    Negotiation,
    InvalidResponse,
    ResponseIdMismatch,
    TaskIdMismatch,
    InvalidInputResponses,
    UpdateRequiresInput,
    InvalidProgress,
    MissingTerminal,
    RecordLimit,
    Closed,
    /// The explicit tool-header plan could not be bound or projected locally.
    ParameterHeaders(ToolHeaderDispatchError),
    HttpStatus {
        status: u16,
    },
    Remote {
        code: JsonInteger,
    },
    Session(OAuthSessionError),
}

impl fmt::Display for ManagedTasksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpStatus { status } => {
                write!(f, "managed Task request rejected with HTTP {status}")
            }
            Self::Remote { code } => write!(f, "managed Task request failed with JSON-RPC {code}"),
            Self::Session(error) => fmt::Display::fmt(error, f),
            Self::ParameterHeaders(error) => fmt::Display::fmt(error, f),
            other => f.write_str(match other {
                Self::InvalidLimits => "invalid managed Tasks limits",
                Self::InvalidRequest => "invalid managed Task request",
                Self::RequestTooLarge => "managed Task request exceeds its byte limit",
                Self::Negotiation => "resource did not admit the exact official Tasks surface",
                Self::InvalidResponse => "managed Task response failed protocol admission",
                Self::ResponseIdMismatch => "Task response does not match the request identity",
                Self::TaskIdMismatch => "Task response identifies a different task",
                Self::InvalidInputResponses => {
                    "Task answers do not match the observed input ledger"
                }
                Self::UpdateRequiresInput => "Task update requires an input-required snapshot",
                Self::InvalidProgress => "Task progress is uncorrelated or not increasing",
                Self::MissingTerminal => "Task stream ended without its terminal result",
                Self::RecordLimit => "managed Task response record limit exceeded",
                Self::Closed => "managed Task call is closed",
                Self::HttpStatus { .. }
                | Self::Remote { .. }
                | Self::Session(_)
                | Self::ParameterHeaders(_) => unreachable!(),
            }),
        }
    }
}

impl std::error::Error for ManagedTasksError {}
impl From<OAuthSessionError> for ManagedTasksError {
    fn from(error: OAuthSessionError) -> Self {
        Self::Session(error)
    }
}

/// Incremental operation activity or the selected method's terminal result.
/// Update/cancel acknowledge the operation; they do not invent a task snapshot.
pub enum ManagedTaskEvent {
    Notification(Box<ServerNotification>),
    ToolResult(Box<FinalCoreResult>),
    Snapshot(Box<GetTaskResult>),
    Updated(UpdateTaskResult),
    Cancelled(CancelTaskResult),
}

/// Explicit Tasks-capable view of a managed login. Creating this view is local;
/// every operation performs fresh resource discovery before its Task POST.
/// Other extension settings must use their own negotiated clients.
#[derive(Clone)]
pub struct ManagedTasksClient {
    session: ManagedOAuthSession,
    metadata: Value,
    limits: ManagedTasksLimits,
    reviewed_tool_headers: Option<Arc<ReviewedToolHeaders>>,
}

impl ManagedTasksClient {
    pub fn new(
        session: ManagedOAuthSession,
        metadata: FinalRequestMeta,
        limits: ManagedTasksLimits,
    ) -> Result<Self, ManagedTasksError> {
        let metadata = tasks_metadata(metadata)?;
        Ok(Self {
            session,
            metadata,
            limits,
            reviewed_tool_headers: None,
        })
    }

    /// Selects an explicitly reviewed header plan for this resource's tool.
    ///
    /// Initial calls and every resumed tool round project from their exact
    /// final JSON-RPC body before credential acquisition or discovery. A call
    /// to a different tool is refused, never silently sent without the review.
    /// Discovery and Task get/update/cancel remain free of tool-argument headers.
    /// Clones share the immutable review, not invocation values or credentials.
    ///
    /// A review cannot be replaced on this client. Construct another client
    /// for a changed schema or disclosure policy; the host owns review freshness.
    /// No callback, network request or credential acquisition occurs here.
    pub fn with_reviewed_tool_headers(
        mut self,
        reviewed: Arc<ReviewedToolHeaders>,
    ) -> Result<Self, ManagedTasksError> {
        if self.reviewed_tool_headers.is_some() {
            return Err(ManagedTasksError::ParameterHeaders(
                ToolHeaderDispatchError::AlreadyProjected,
            ));
        }
        if reviewed.resource() != self.session.resource() {
            return Err(ManagedTasksError::ParameterHeaders(
                ToolHeaderDispatchError::TargetMismatch,
            ));
        }
        self.reviewed_tool_headers = Some(reviewed);
        Ok(self)
    }

    pub async fn request(
        &self,
        cx: &Cx,
        ids: ManagedTaskRequestIds,
        request: ManagedTaskRequest,
    ) -> Result<ManagedTaskCall, ManagedTasksError> {
        self.request_with_cancellation(cx, &McpRequestCancellation::new(), ids, request)
            .await
    }

    /// Validates before renewal/discovery, then dispatches one Task operation.
    /// The single deadline includes credential acquisition, discovery, response
    /// reads and caller pauses. No HTTP failure causes a retry or a downgrade.
    /// All operation responses may be JSON or request-scoped SSE. Streamed
    /// notifications never replace the method-owned terminal result, and a
    /// terminal remains provisional until clean response-body EOF.
    pub async fn request_with_cancellation(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        ids: ManagedTaskRequestIds,
        request: ManagedTaskRequest,
    ) -> Result<ManagedTaskCall, ManagedTasksError> {
        self.session.check(cx, cancellation)?;
        let deadline = deadline_after(cx, self.limits.timeout)?;
        let prepared = prepare(
            self.session.resource().as_str(),
            &self.metadata,
            &ids.operation,
            request,
            self.limits,
        )?;
        let round = self.prepare_round(ids, prepared)?;
        let credential = self
            .session
            .await_active(cx, cancellation, deadline, None, async {
                self.session
                    .credential_with_cancellation(cx, cancellation)
                    .await
            })
            .await?;
        self.execute_round(
            cx,
            cancellation,
            round,
            &credential,
            deadline,
            self.limits.records,
        )
        .await
    }

    // All serialization and local bounds precede renewal or network effects.
    // Continuations use this same preparation without adding prior answers or
    // requestState to discovery, which is not part of the tool continuation.
    fn prepare_round(
        &self,
        ids: ManagedTaskRequestIds,
        mut prepared: PreparedTask,
    ) -> Result<PreparedTaskRound, ManagedTasksError> {
        // This is the common boundary AFTER initial/continuation serialization.
        // Installing fields earlier would lose them when a resumed body is
        // rebuilt, or risk copying fields from a different invocation.
        if matches!(&prepared.decoder, TaskDecoder::Tool(_))
            && let Some(reviewed) = self.reviewed_tool_headers.as_deref()
        {
            prepared.wire = prepared
                .wire
                .with_reviewed_tool_headers(reviewed)
                .map_err(ManagedTasksError::ParameterHeaders)?;
        }
        let discovery = discovery_request(&self.metadata)?;
        let params = discovery
            .encode_params()
            .map_err(|_| ManagedTasksError::InvalidRequest)?
            .ok_or(ManagedTasksError::InvalidRequest)?;
        let discover_wire = encode_request(
            self.session.resource().as_str(),
            "server/discover",
            &ids.discovery,
            params,
            None,
            self.limits.request_bytes,
        )?;
        Ok(PreparedTaskRound {
            ids,
            prepared,
            discovery,
            discover_wire,
        })
    }

    // Every round retains fresh discovery and exact Tasks-surface admission.
    // The credential and absolute deadline belong to the caller: this method
    // cannot silently renew them while replaying a server continuation state.
    async fn execute_round(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        round: PreparedTaskRound,
        credential: &OAuthCredentialSnapshot,
        deadline: Time,
        records: usize,
    ) -> Result<ManagedTaskCall, ManagedTasksError> {
        if records == 0 {
            return Err(ManagedTasksError::RecordLimit);
        }
        let PreparedTaskRound {
            ids,
            prepared,
            discovery,
            discover_wire,
        } = round;
        let response = self
            .execute_bound(cx, cancellation, deadline, credential, &discover_wire)
            .await?;
        require_json(&response)?;
        let bytes = self
            .session
            .await_active(
                cx,
                cancellation,
                deadline,
                Some(credential.expires_at),
                async { response.read_to_end(cx, self.limits.frame_bytes).await },
            )
            .await?;
        let (envelope, source) = response_source(&bytes, &ids.discovery, self.limits.frame_bytes)?;
        let CoreResult::Final(FinalCoreResult::Discover(discovered)) = discovery
            .decode_response_result(&envelope, source)
            .map_err(|_| ManagedTasksError::InvalidResponse)?
        else {
            return Err(ManagedTasksError::InvalidResponse);
        };
        admit_discovery(&discovered, &prepared.decoder)?;
        // No credential acquisition occurs between discovery and the operation:
        // a concurrent refresh may create a newer snapshot, never replace this one.
        let response = self
            .execute_bound(cx, cancellation, deadline, credential, &prepared.wire)
            .await?;
        let limits = ManagedTasksLimits {
            records: records.min(self.limits.records),
            ..self.limits
        };
        ManagedTaskCall::from_response(response, prepared, ids.operation, limits, deadline)
    }

    async fn execute_bound(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Time,
        credential: &OAuthCredentialSnapshot,
        wire: &ModernHttpRequest,
    ) -> Result<ManagedOAuthResponse, ManagedTasksError> {
        self.session.check(cx, cancellation)?;
        // Discovery and the subsequent mutation both require this same live
        // snapshot; withholding its header must never become anonymous dispatch.
        let wire = credential.authorize_request(wire)?;
        let head_deadline = deadline.min(deadline_after(
            cx,
            self.session.inner.policy.response_head_timeout,
        )?);
        let executor = self.session.inner.client.resource_http_executor();
        let response = self
            .session
            .await_credential(
                cx,
                cancellation,
                head_deadline,
                credential.expires_at,
                &credential.credential.revoked,
                async {
                    executor
                        .execute_with_cancellation(cx, cancellation, &wire)
                        .await
                        .map_err(OAuthSessionError::Http)
                },
            )
            .await?;
        if response.metadata().status() != 200 {
            return Err(ManagedTasksError::HttpStatus {
                status: response.metadata().status(),
            });
        }
        Ok(ManagedOAuthResponse::from_snapshot(
            response,
            self.session.clone(),
            cancellation.clone(),
            credential,
        ))
    }
}

// All authenticated Tasks clients select the decoder from the operation they
// sent. A Get checks the task identity separately from JSON-RPC correlation.
pub(in crate::http_auth) enum TaskDecoder {
    Tool(Box<CoreRequest>),
    Get(TaskId),
    Update,
    Cancel,
}
struct PreparedTask {
    wire: ModernHttpRequest,
    decoder: TaskDecoder,
    options: HttpNotificationOptions,
}
struct PreparedTaskRound {
    ids: ManagedTaskRequestIds,
    prepared: PreparedTask,
    discovery: CoreRequest,
    discover_wire: ModernHttpRequest,
}
enum TaskBody {
    Json(Box<ManagedOAuthResponse>),
    Sse(Box<ManagedOAuthSseStream>),
}

// Parser syntax has its own bounded allowance; frame_bytes still caps the
// actual JSON-RPC payload in decode_stream_record/response_source. A valid
// exact-sized payload must not fail merely because SSE adds `data:` and LF.
fn task_sse_limits(frame_bytes: usize) -> Result<SseLimits, ManagedTasksError> {
    // Preserve space for `data: ` and an optional leading three-byte UTF-8
    // BOM, which the parser counts before stripping it from the first line.
    let line = frame_bytes
        .checked_add(16)
        .ok_or(ManagedTasksError::InvalidLimits)?;
    // A payload may span up to 4,096 data lines. Framing overhead is a
    // separate bounded allowance, not 64 bytes shared by the entire event.
    // The ordinary 8 MiB payload therefore has LIMIT-01's 9 MiB event budget.
    let event = frame_bytes
        .checked_add(1024 * 1024)
        .ok_or(ManagedTasksError::InvalidLimits)?;
    SseLimits::with_data_lines(line, event, 64, 4096).ok_or(ManagedTasksError::InvalidLimits)
}

/// One owned response. Pending reads take socket ownership before suspension;
/// abandonment, error, cancellation or expiry cannot leave a reusable parser.
pub struct ManagedTaskCall {
    body: Option<TaskBody>,
    decoder: TaskDecoder,
    session: ManagedOAuthSession,
    cancellation: McpRequestCancellation,
    request_id: RequestId,
    options: HttpNotificationOptions,
    last_progress: Option<ExactNonNegativeJsonNumber>,
    deadline: Time,
    expires_at: Instant,
    generation: u64,
    revocation: McpRequestCancellation,
    limits: ManagedTasksLimits,
    records: usize,
    finished: bool,
}

impl ManagedTaskCall {
    fn from_response(
        response: ManagedOAuthResponse,
        prepared: PreparedTask,
        request_id: RequestId,
        limits: ManagedTasksLimits,
        deadline: Time,
    ) -> Result<Self, ManagedTasksError> {
        let session = response.session.clone();
        let cancellation = response.cancellation.clone();
        let expires_at = response.expires_at;
        let generation = response.generation;
        let revocation = response.revocation.clone();
        let body = match response.metadata().kind() {
            ModernHttpResponseKind::Json => TaskBody::Json(Box::new(response)),
            ModernHttpResponseKind::Sse => {
                // Representation never selects a different result family:
                // the prepared decoder still owns get/update/cancel/tool semantics.
                let framing = task_sse_limits(limits.frame_bytes)?;
                TaskBody::Sse(Box::new(response.into_sse_stream(framing)?))
            }
            _ => return Err(ManagedTasksError::InvalidResponse),
        };
        Ok(Self {
            body: Some(body),
            decoder: prepared.decoder,
            session,
            cancellation,
            request_id,
            options: prepared.options,
            last_progress: None,
            deadline,
            expires_at,
            generation,
            revocation,
            limits,
            records: 0,
            finished: false,
        })
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }
    pub fn credential_generation(&self) -> u64 {
        self.generation
    }
    pub fn close(&mut self) {
        self.body = None;
    }

    // Lifecycle consumers need the method-owned result, not the first SSE
    // record. Progress/logging/catalog notifications are valid intermediate
    // records even on get/update/cancel. They do not acknowledge a mutation or
    // replace the authoritative snapshot used for reconciliation.
    //
    // Drain through next_event, never through the raw stream: correlation,
    // monotonic progress, record limits, original credential/deadline and clean
    // terminal EOF remain enforced there. No limit is reset between records.
    // These internal callers observe snapshots/ACKs only; public callers that
    // need incremental notifications retain the unchanged next_event API.
    // Abandonment during any read still takes/drops body custody in next_event.
    async fn next_terminal(
        &mut self,
        cx: &Cx,
    ) -> Result<Option<ManagedTaskEvent>, ManagedTasksError> {
        loop {
            match self.next_event(cx).await? {
                Some(ManagedTaskEvent::Notification(_)) => {}
                terminal => return Ok(terminal),
            }
        }
    }

    /// Results are delivered once. EOF without a result is an error. Session
    /// renewal never lengthens the credential lifetime of this response.
    /// SSE terminals remain provisional until clean body EOF. Trailing records
    /// or a failed final read withhold the result rather than starting a Task
    /// polling/continuation workflow from an incompletely validated response.
    pub async fn next_event(
        &mut self,
        cx: &Cx,
    ) -> Result<Option<ManagedTaskEvent>, ManagedTasksError> {
        if self.finished {
            return Ok(None);
        }
        let body = self.body.take().ok_or(ManagedTasksError::Closed)?;
        self.session.check(cx, &self.cancellation)?;
        if self.revocation.is_cancel_requested() {
            return Err(OAuthSessionError::LoginRequired.into());
        }
        if self.records >= self.limits.records {
            return Err(ManagedTasksError::RecordLimit);
        }
        let (event, remaining) = match body {
            TaskBody::Json(response) => {
                let bytes = self
                    .session
                    .await_active(
                        cx,
                        &self.cancellation,
                        self.deadline,
                        Some(self.expires_at),
                        async { (*response).read_to_end(cx, self.limits.frame_bytes).await },
                    )
                    .await?;
                (
                    decode_result(
                        &self.decoder,
                        &bytes,
                        &self.request_id,
                        self.limits.frame_bytes,
                    )?,
                    None,
                )
            }
            TaskBody::Sse(mut stream) => {
                let payload = self
                    .session
                    .await_active(
                        cx,
                        &self.cancellation,
                        self.deadline,
                        Some(self.expires_at),
                        async { stream.next_event(cx).await },
                    )
                    .await?
                    .ok_or(ManagedTasksError::MissingTerminal)?;
                let event = decode_stream_record(
                    &self.decoder,
                    payload.as_bytes(),
                    &self.request_id,
                    self.limits.frame_bytes,
                    &self.options,
                    &mut self.last_progress,
                )?;
                (event, Some(TaskBody::Sse(stream)))
            }
        };
        self.session.check(cx, &self.cancellation)?;
        if self.revocation.is_cancel_requested() {
            return Err(OAuthSessionError::LoginRequired.into());
        }
        if Instant::now() >= self.expires_at {
            return Err(OAuthSessionError::LoginRequired.into());
        }
        if cx.now() >= self.deadline {
            return Err(OAuthSessionError::TimedOut.into());
        }
        let event = if matches!(&event, ManagedTaskEvent::Notification(_)) {
            self.body = remaining;
            event
        } else {
            let event = match remaining {
                Some(TaskBody::Sse(mut stream)) => {
                    self.finish_terminal(cx, event, async { stream.next_event(cx).await })
                        .await?
                }
                _ => event,
            };
            self.finished = true;
            event
        };
        self.records += 1;
        Ok(Some(event))
    }

    // A task ID or input-required state is not publishable until the finite
    // response body ends cleanly. Keep both the result and the read owned by
    // this future, including while a peer withholds EOF. The original login
    // expiry, operation deadline, session closure and cancellation all remain
    // active; renewal must never extend this response's authority.
    async fn finish_terminal(
        &mut self,
        cx: &Cx,
        event: ManagedTaskEvent,
        next: impl std::future::Future<Output = Result<Option<String>, OAuthSessionError>>,
    ) -> Result<ManagedTaskEvent, ManagedTasksError> {
        let trailing = self
            .session
            .await_credential(
                cx,
                &self.cancellation,
                self.deadline,
                self.expires_at,
                &self.revocation,
                next,
            )
            .await?;
        if trailing.is_some() {
            return Err(ManagedTasksError::InvalidResponse);
        }
        self.session.check(cx, &self.cancellation)?;
        if self.revocation.is_cancel_requested() {
            return Err(OAuthSessionError::LoginRequired.into());
        }
        if Instant::now() >= self.expires_at {
            return Err(OAuthSessionError::LoginRequired.into());
        }
        if cx.now() >= self.deadline {
            return Err(OAuthSessionError::TimedOut.into());
        }
        Ok(event)
    }
}

fn tasks_metadata(metadata: FinalRequestMeta) -> Result<Value, ManagedTasksError> {
    let mut metadata =
        serde_json::to_value(metadata).map_err(|_| ManagedTasksError::InvalidRequest)?;
    let _ = discovery_request(&metadata)?;
    let capabilities = metadata
        .get_mut(FINAL_CLIENT_CAPABILITIES_META_KEY)
        .and_then(Value::as_object_mut)
        .ok_or(ManagedTasksError::InvalidRequest)?;
    if capabilities
        .get("extensions")
        .is_some_and(|value| !value.as_object().is_some_and(serde_json::Map::is_empty))
    {
        return Err(ManagedTasksError::Negotiation);
    }
    // Explicit Tasks-client construction establishes the local selection.
    // Advertise it on discovery as well as every subsequent operation POST.
    capabilities.insert(
        "extensions".to_owned(),
        serde_json::json!({TASKS_EXTENSION:{}}),
    );
    Ok(metadata)
}

fn discovery_request(metadata: &Value) -> Result<CoreRequest, ManagedTasksError> {
    CoreRequest::decode(
        ProtocolEra::Modern2026,
        "server/discover",
        Some(&serde_json::json!({"_meta": metadata})),
    )
    .map_err(|_| ManagedTasksError::InvalidRequest)
}

fn admit_discovery(
    discovery: &ServerDiscoverResult,
    decoder: &TaskDecoder,
) -> Result<(), ManagedTasksError> {
    if !discovery
        .supported_versions()
        .iter()
        .any(|version| version == FINAL_PROTOCOL_VERSION)
    {
        return Err(ManagedTasksError::Negotiation);
    }
    match decoder {
        TaskDecoder::Tool(_) => crate::admit_final_tasks_result_discriminator(discovery, "task"),
        TaskDecoder::Get(_) => crate::admit_final_tasks_discovery_surface(
            discovery,
            TASK_GET,
            ExtensionDirection::ClientToServer,
        ),
        TaskDecoder::Update => crate::admit_final_tasks_discovery_surface(
            discovery,
            TASK_UPDATE,
            ExtensionDirection::ClientToServer,
        ),
        TaskDecoder::Cancel => crate::admit_final_tasks_discovery_surface(
            discovery,
            TASK_CANCEL,
            ExtensionDirection::ClientToServer,
        ),
    }
    .map_err(|_| ManagedTasksError::Negotiation)
}

/// All three HTTP session types send just the Task ID and answers. Check the
/// retained snapshot before producing those parameters, then correlate the
/// encoded answers with the same ledger used for the typed inputs.
pub(in crate::http_auth) fn prepare_task_update(
    id: &RequestId,
    request: TaskRequestMeta,
    task: &Task,
    input_responses: TaskInputResponses,
) -> Result<Value, ManagedTasksError> {
    let requests = task
        .input_requests()
        .ok_or(ManagedTasksError::UpdateRequiresInput)?;
    let ledger = TaskInputLedger::from_requests(requests)
        .map_err(|_| ManagedTasksError::InvalidInputResponses)?;
    ledger
        .validate_responses(&input_responses)
        .map_err(|_| ManagedTasksError::InvalidInputResponses)?;
    let wire = TaskMethodRequest::new(
        id.clone(),
        TASK_UPDATE,
        UpdateTaskParams {
            request,
            task_id: task.base().task_id.clone(),
            input_responses,
        },
    );
    let wire = TaskMethodRequest::decode_update(
        serde_json::to_value(wire).map_err(|_| ManagedTasksError::InvalidRequest)?,
        &ledger,
    )
    .map_err(|_| ManagedTasksError::InvalidInputResponses)?;
    serde_json::to_value(wire.params).map_err(|_| ManagedTasksError::InvalidRequest)
}

fn prepare(
    target: &str,
    metadata: &Value,
    id: &RequestId,
    request: ManagedTaskRequest,
    limits: ManagedTasksLimits,
) -> Result<PreparedTask, ManagedTasksError> {
    let mut metadata = metadata.clone();
    let capabilities = metadata
        .get_mut(FINAL_CLIENT_CAPABILITIES_META_KEY)
        .and_then(Value::as_object_mut)
        .ok_or(ManagedTasksError::InvalidRequest)?;
    capabilities.insert(
        "extensions".to_owned(),
        serde_json::json!({TASKS_EXTENSION: {}}),
    );
    let request_meta = TaskRequestMeta {
        meta: serde_json::from_value(metadata.clone())
            .map_err(|_| ManagedTasksError::InvalidRequest)?,
    };
    let (method, parameters, name, decoder) = match request {
        ManagedTaskRequest::CallTool { name, arguments } => {
            let mut params = serde_json::json!({"_meta": metadata, "name": name});
            if let Some(arguments) = arguments {
                params["arguments"] = arguments;
            }
            let core = CoreRequest::decode(ProtocolEra::Modern2026, "tools/call", Some(&params))
                .map_err(|_| ManagedTasksError::InvalidRequest)?;
            (
                "tools/call",
                params,
                Some(name),
                TaskDecoder::Tool(Box::new(core)),
            )
        }
        ManagedTaskRequest::Get(task_id) => {
            let wire = TaskMethodRequest::new(
                id.clone(),
                TASK_GET,
                GetTaskParams {
                    request: request_meta,
                    task_id: task_id.clone(),
                },
            );
            let wire = TaskMethodRequest::decode(
                serde_json::to_value(wire).map_err(|_| ManagedTasksError::InvalidRequest)?,
            )
            .map_err(|_| ManagedTasksError::InvalidRequest)?;
            (
                TASK_GET,
                serde_json::to_value(wire.params).map_err(|_| ManagedTasksError::InvalidRequest)?,
                None,
                TaskDecoder::Get(task_id),
            )
        }
        ManagedTaskRequest::Update {
            task,
            input_responses,
        } => (
            TASK_UPDATE,
            prepare_task_update(id, request_meta, &task, input_responses)?,
            None,
            TaskDecoder::Update,
        ),
        ManagedTaskRequest::Cancel(task_id) => {
            let wire = TaskMethodRequest::new(
                id.clone(),
                TASK_CANCEL,
                CancelTaskParams {
                    request: request_meta,
                    task_id,
                },
            );
            let wire = TaskMethodRequest::decode_cancel(
                serde_json::to_value(wire).map_err(|_| ManagedTasksError::InvalidRequest)?,
            )
            .map_err(|_| ManagedTasksError::InvalidRequest)?;
            (
                TASK_CANCEL,
                serde_json::to_value(wire.params).map_err(|_| ManagedTasksError::InvalidRequest)?,
                None,
                TaskDecoder::Cancel,
            )
        }
    };
    let options = HttpNotificationOptions::from_params(&parameters)
        .map_err(|_| ManagedTasksError::InvalidRequest)?;
    let wire = encode_request(target, method, id, parameters, name, limits.request_bytes)?;
    Ok(PreparedTask {
        wire,
        decoder,
        options,
    })
}

fn encode_request(
    target: &str,
    method: &str,
    id: &RequestId,
    params: Value,
    mut name: Option<String>,
    maximum: usize,
) -> Result<ModernHttpRequest, ManagedTasksError> {
    id.validate()
        .map_err(|_| ManagedTasksError::InvalidRequest)?;
    if matches!(method, TASK_GET | TASK_UPDATE | TASK_CANCEL) {
        // Mirror the exact opaque task identity in the actual body, not the
        // JSON-RPC ID, credential identity or resource URL. Never repair a
        // conflicting explicit mirror by silently changing the operation.
        let task_id = params
            .get("taskId")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(ManagedTasksError::InvalidRequest)?;
        if name.as_deref().is_some_and(|value| value != task_id) {
            return Err(ManagedTasksError::InvalidRequest);
        }
        name = Some(task_id.to_owned());
    }
    let envelope = serde_json::json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params});
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        maximum,
    };
    serde_json::to_writer(&mut writer, &envelope)
        .map_err(|_| ManagedTasksError::RequestTooLarge)?;
    ModernHttpRequest::new(target, writer.bytes, FINAL_PROTOCOL_VERSION, method, name)
        .map_err(|_| ManagedTasksError::InvalidRequest)
}

fn require_json(response: &ManagedOAuthResponse) -> Result<(), ManagedTasksError> {
    if response.metadata().kind() == ModernHttpResponseKind::Json {
        Ok(())
    } else {
        Err(ManagedTasksError::InvalidResponse)
    }
}

pub(in crate::http_auth) fn response_source<'a>(
    bytes: &'a [u8],
    id: &RequestId,
    maximum: usize,
) -> Result<(JsonRpcResponse, &'a str), ManagedTasksError> {
    let (response, source) = AdmittedJsonRpcEnvelope::new(bytes, maximum)
        .map_err(|_| ManagedTasksError::InvalidResponse)?
        .decode_response()
        .map_err(|_| ManagedTasksError::InvalidResponse)?;
    correlate_response(response, source, id)
}

fn correlate_response<'a>(
    response: JsonRpcResponse,
    source: Option<&'a str>,
    id: &RequestId,
) -> Result<(JsonRpcResponse, &'a str), ManagedTasksError> {
    if !response
        .id
        .as_ref()
        .is_some_and(|actual| actual.correlates_with(id))
    {
        return Err(ManagedTasksError::ResponseIdMismatch);
    }
    if let Some(error) = &response.error {
        return Err(ManagedTasksError::Remote {
            code: error.code.clone(),
        });
    }
    Ok((response, source.ok_or(ManagedTasksError::InvalidResponse)?))
}

pub(in crate::http_auth) fn decode_result(
    decoder: &TaskDecoder,
    bytes: &[u8],
    id: &RequestId,
    maximum: usize,
) -> Result<ManagedTaskEvent, ManagedTasksError> {
    let (response, source) = response_source(bytes, id, maximum)?;
    decode_correlated_result(decoder, &response, source)
}

// The SSE decoder already admitted this frame to distinguish a notification
// from a response. Keep its token paired with the same envelope.
pub(in crate::http_auth) fn decode_stream_result(
    decoder: &TaskDecoder,
    response: JsonRpcResponse,
    source: Option<&str>,
    id: &RequestId,
) -> Result<ManagedTaskEvent, ManagedTasksError> {
    let (response, source) = correlate_response(response, source, id)?;
    decode_correlated_result(decoder, &response, source)
}

fn decode_correlated_result(
    decoder: &TaskDecoder,
    response: &JsonRpcResponse,
    source: &str,
) -> Result<ManagedTaskEvent, ManagedTasksError> {
    match decoder {
        TaskDecoder::Tool(core) => {
            let CoreResult::Final(result) = core
                .decode_response_result(response, source)
                .map_err(|_| ManagedTasksError::InvalidResponse)?
            else {
                return Err(ManagedTasksError::InvalidResponse);
            };
            tool_result(result)
        }
        TaskDecoder::Get(expected) => {
            let result: GetTaskResult =
                serde_json::from_str(source).map_err(|_| ManagedTasksError::InvalidResponse)?;
            if &result.task.base().task_id != expected {
                return Err(ManagedTasksError::TaskIdMismatch);
            }
            Ok(ManagedTaskEvent::Snapshot(Box::new(result)))
        }
        TaskDecoder::Update => serde_json::from_str(source)
            .map(ManagedTaskEvent::Updated)
            .map_err(|_| ManagedTasksError::InvalidResponse),
        TaskDecoder::Cancel => serde_json::from_str(source)
            .map(ManagedTaskEvent::Cancelled)
            .map_err(|_| ManagedTasksError::InvalidResponse),
    }
}

pub(in crate::http_auth) fn decode_stream_record(
    decoder: &TaskDecoder,
    bytes: &[u8],
    id: &RequestId,
    maximum: usize,
    options: &HttpNotificationOptions,
    last_progress: &mut Option<ExactNonNegativeJsonNumber>,
) -> Result<ManagedTaskEvent, ManagedTasksError> {
    let (message, source) = JsonRpcMessage::decode_strict_with_source(bytes, maximum)
        .map_err(|_| ManagedTasksError::InvalidResponse)?;
    match message {
        JsonRpcMessage::Response(response) => decode_stream_result(decoder, response, source, id),
        JsonRpcMessage::Request(request) => {
            let notification =
                admit_http_notification(source, &request, options, last_progress.as_ref())
                    .map_err(|error| match error {
                        ManagedCoreError::InvalidProgress => ManagedTasksError::InvalidProgress,
                        _ => ManagedTasksError::InvalidResponse,
                    })?;
            if let ServerNotification::Progress(update) = &notification {
                *last_progress = Some(update.progress.clone());
            }
            Ok(ManagedTaskEvent::Notification(Box::new(notification)))
        }
    }
}

fn tool_result(result: FinalCoreResult) -> Result<ManagedTaskEvent, ManagedTasksError> {
    match result {
        FinalCoreResult::ToolsCall { .. }
        | FinalCoreResult::ToolsCallTask { .. }
        | FinalCoreResult::ToolsCallInputRequired { .. } => {
            Ok(ManagedTaskEvent::ToolResult(Box::new(result)))
        }
        _ => Err(ManagedTasksError::InvalidResponse),
    }
}

struct BoundedWriter {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("managed Tasks request limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastmcp_protocol::ClientCapabilities;
    use serde_json::json;

    fn meta() -> Value {
        serde_json::to_value(FinalRequestMeta::new(ClientCapabilities::default())).unwrap()
    }
    fn task_id() -> TaskId {
        TaskId::parse("task-one").unwrap()
    }
    fn input_task() -> Task {
        serde_json::from_value(json!({
            "taskId":"task-one", "status":"input_required", "createdAt":"2026-09-16T00:00:00Z",
            "lastUpdatedAt":"2026-09-16T00:00:00Z", "ttlMs":60000,
            "inputRequests":{"roots":{"method":"roots/list"}}
        }))
        .unwrap()
    }
    fn envelope(result: &str) -> Vec<u8> {
        format!(r#"{{"jsonrpc":"2.0","id":2,"result":{result}}}"#).into_bytes()
    }

    #[test]
    fn task_requests_use_the_shared_codec_and_exact_empty_settings() {
        for request in [
            ManagedTaskRequest::Get(task_id()),
            ManagedTaskRequest::Cancel(task_id()),
            ManagedTaskRequest::CallTool {
                name: "echo".to_owned(),
                arguments: None,
            },
        ] {
            let prepared = prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                request,
                ManagedTasksLimits::default(),
            )
            .unwrap();
            let wire: Value = serde_json::from_slice(prepared.wire.body()).unwrap();
            assert_eq!(
                wire["params"]["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"],
                json!({TASKS_EXTENSION:{}})
            );
            assert_eq!(wire["id"], 2);
            assert!(
                !prepared
                    .wire
                    .headers()
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("authorization")
                        || name.eq_ignore_ascii_case("mcp-session-id"))
            );
        }
    }

    #[test]
    fn update_requires_the_current_input_ledger_not_a_syntactically_valid_map() {
        let answers = |key: &str| {
            serde_json::from_value::<TaskInputResponses>(json!({key:{"roots":[]}})).unwrap()
        };
        let mut edited = input_task();
        let Task::InputRequired { base, .. } = &mut edited else {
            unreachable!();
        };
        base.status = fastmcp_protocol::FinalTaskStatus::Cancelled;
        assert!(matches!(
            prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                ManagedTaskRequest::Update {
                    task: Box::new(edited),
                    input_responses: answers("roots")
                },
                ManagedTasksLimits::default()
            ),
            Err(ManagedTasksError::UpdateRequiresInput)
        ));
        assert!(
            prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                ManagedTaskRequest::Update {
                    task: Box::new(input_task()),
                    input_responses: answers("roots")
                },
                ManagedTasksLimits::default()
            )
            .is_ok()
        );
        let wrong_kind = serde_json::from_value(json!({"roots":{"action":"accept"}})).unwrap();
        assert!(matches!(
            prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                ManagedTaskRequest::Update {
                    task: Box::new(input_task()),
                    input_responses: wrong_kind
                },
                ManagedTasksLimits::default()
            ),
            Err(ManagedTasksError::InvalidInputResponses)
        ));
    }

    #[test]
    fn response_identity_and_task_identity_are_independently_checked() {
        let task = r#"{"resultType":"complete","taskId":"task-one","status":"working","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000}"#;
        assert!(matches!(
            decode_result(
                &TaskDecoder::Get(task_id()),
                &envelope(task),
                &RequestId::Number(2),
                4096
            ),
            Ok(ManagedTaskEvent::Snapshot(_))
        ));
        assert!(matches!(
            decode_result(
                &TaskDecoder::Get(task_id()),
                &envelope(task),
                &RequestId::String("2".to_owned()),
                4096
            ),
            Err(ManagedTasksError::ResponseIdMismatch)
        ));
        assert!(matches!(
            decode_result(
                &TaskDecoder::Get(TaskId::parse("task-two").unwrap()),
                &envelope(task),
                &RequestId::Number(2),
                4096
            ),
            Err(ManagedTasksError::TaskIdMismatch)
        ));
    }

    #[test]
    fn raw_task_inputs_reject_erased_shapes_in_get_and_tool_results() {
        let tool = prepare(
            "https://mcp.example/mcp",
            &meta(),
            &RequestId::Number(2),
            ManagedTaskRequest::CallTool {
                name: "echo".to_owned(),
                arguments: None,
            },
            ManagedTasksLimits::default(),
        )
        .unwrap();
        let get = TaskDecoder::Get(task_id());
        let result = |kind: &str, descriptor: &Value| {
            let mut result = serde_json::to_value(input_task()).unwrap();
            result["resultType"] = json!(kind);
            result["inputRequests"] = json!({"one":descriptor});
            envelope(&result.to_string())
        };
        for descriptor in [
            json!({"method":"roots/list"}),
            json!({"method":"roots/list","params":{}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,
                "tools":[{"name":"echo","inputSchema":{"type":"object"}}],"toolChoice":{},"includeContext":"allServers"}}),
        ] {
            assert!(matches!(
                decode_result(
                    &get,
                    &result("complete", &descriptor),
                    &RequestId::Number(2),
                    4096
                ),
                Ok(ManagedTaskEvent::Snapshot(_))
            ));
            assert!(matches!(
                decode_stream_record(
                    &tool.decoder,
                    &result("task", &descriptor),
                    &RequestId::Number(2),
                    4096,
                    &tool.options,
                    &mut None
                ),
                Ok(ManagedTaskEvent::ToolResult(_))
            ));
        }
        for descriptor in [
            json!({"method":"roots/list","params":[]}),
            json!({"method":"sampling/createMessage","params":[[],16]}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"tools":null}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"toolChoice":null}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"includeContext":null}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"toolChoice":[]}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"toolChoice":{"mode":{"auto":null}}}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"includeContext":{"allServers":null}}}),
            json!({"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,
                "tools":[["echo",null,null,null,{"type":"object"}]]}}),
        ] {
            assert!(matches!(
                decode_result(
                    &get,
                    &result("complete", &descriptor),
                    &RequestId::Number(2),
                    4096
                ),
                Err(ManagedTasksError::InvalidResponse)
            ));
            assert!(matches!(
                decode_result(
                    &tool.decoder,
                    &result("task", &descriptor),
                    &RequestId::Number(2),
                    4096
                ),
                Err(ManagedTasksError::InvalidResponse)
            ));
            assert!(matches!(
                decode_stream_record(
                    &tool.decoder,
                    &result("task", &descriptor),
                    &RequestId::Number(2),
                    4096,
                    &tool.options,
                    &mut None
                ),
                Err(ManagedTasksError::InvalidResponse)
            ));
        }
        let ordinary = envelope(
            r#"{"resultType":"complete","content":[],"status":"input_required","inputRequests":{"opaque":{"params":[]}}}"#,
        );
        assert!(
            matches!(decode_result(&tool.decoder, &ordinary, &RequestId::Number(2), 4096),
            Ok(ManagedTaskEvent::ToolResult(result)) if matches!(*result, FinalCoreResult::ToolsCall { .. }))
        );
    }

    #[test]
    fn raw_task_shape_checks_preserve_exact_numbers_and_strict_envelope_precedence() {
        let source = r#"{"resultType":"complete","taskId":"task-one","status":"input_required","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000,"inputRequests":{"sample":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":18446744073709551617}}}}"#;
        let bytes = envelope(source);
        let (response, retained) = response_source(&bytes, &RequestId::Number(2), 4096).unwrap();
        let before = serde_json::to_value(&response).unwrap();
        let admitted = decode_correlated_result(&TaskDecoder::Get(task_id()), &response, retained)
            .expect("the protocol admits the original descriptor");
        assert!(matches!(admitted, ManagedTaskEvent::Snapshot(_)));
        assert_eq!(retained, source);
        assert_eq!(serde_json::to_value(&response).unwrap(), before);
        let ManagedTaskEvent::Snapshot(snapshot) = decode_result(
            &TaskDecoder::Get(task_id()),
            &bytes,
            &RequestId::Number(2),
            4096,
        )
        .unwrap() else {
            panic!("expected admitted task snapshot")
        };
        let Task::InputRequired { input_requests, .. } = snapshot.task else {
            panic!("expected input-required task")
        };
        let fastmcp_protocol::FinalEmbeddedInputRequest::Sampling(params) =
            &input_requests["sample"]
        else {
            panic!("expected sampling descriptor")
        };
        assert_eq!(params.max_tokens.to_string(), "18446744073709551617");

        let duplicate = r#"{"resultType":"complete","taskId":"task-one","status":"input_required","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000,"inputRequests":{"sample":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":16,"includeContext":"none","includeContext":"allServers"}}}}"#;
        assert!(matches!(
            decode_result(
                &TaskDecoder::Get(task_id()),
                &envelope(duplicate),
                &RequestId::Number(2),
                4096
            ),
            Err(ManagedTasksError::InvalidResponse)
        ));
        let invalid_shape = r#"{"resultType":"complete","taskId":"task-one","status":"input_required","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000,"inputRequests":{"roots":{"method":"roots/list","params":[]}}}"#;
        assert!(matches!(
            decode_result(
                &TaskDecoder::Get(task_id()),
                &envelope(invalid_shape),
                &RequestId::Number(3),
                4096
            ),
            Err(ManagedTasksError::ResponseIdMismatch)
        ));
    }

    #[test]
    fn managed_tasks_message_limits_match_ordinary_mcp() {
        let defaults = ManagedTasksLimits::default();
        let core = crate::http_auth::rpc::ManagedCoreLimits::default();
        assert_eq!(defaults.request_bytes, core.request_bytes());
        assert_eq!(defaults.frame_bytes, core.frame_bytes());
        assert!(
            ManagedTasksLimits::new(
                defaults.request_bytes,
                defaults.frame_bytes,
                defaults.records,
                defaults.timeout,
            )
            .is_ok()
        );
        for (request, frame) in [
            (0, defaults.frame_bytes),
            (defaults.request_bytes, 0),
            (defaults.request_bytes + 1, defaults.frame_bytes),
            (defaults.request_bytes, defaults.frame_bytes + 1),
        ] {
            assert!(matches!(
                ManagedTasksLimits::new(request, frame, defaults.records, defaults.timeout),
                Err(ManagedTasksError::InvalidLimits)
            ));
        }
    }

    #[test]
    fn large_task_requests_preserve_payload_and_exact_encoded_bound() {
        let arguments = json!({"document": "x".repeat(2 * 1024 * 1024)});
        let prepare_call = |limits| {
            prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                ManagedTaskRequest::CallTool {
                    name: "echo".to_owned(),
                    arguments: Some(arguments.clone()),
                },
                limits,
            )
        };
        let defaults = ManagedTasksLimits::default();
        let accepted = prepare_call(defaults).expect("ordinary MCP-sized Task arguments");
        let encoded = accepted.wire.body().len();
        let wire: Value = serde_json::from_slice(accepted.wire.body()).unwrap();
        assert_eq!(wire["params"]["arguments"], arguments);
        assert!(encoded > 1024 * 1024);
        let limits = |request_bytes| {
            ManagedTasksLimits::new(
                request_bytes,
                defaults.frame_bytes,
                defaults.records,
                defaults.timeout,
            )
            .unwrap()
        };
        assert_eq!(
            prepare_call(limits(encoded)).unwrap().wire.body(),
            accepted.wire.body()
        );
        assert!(matches!(
            prepare_call(limits(encoded - 1)),
            Err(ManagedTasksError::RequestTooLarge)
        ));
    }

    #[test]
    fn large_completed_task_json_and_sse_preserve_result_and_explicit_frame_bound() {
        use crate::sse::BoundedSseParser;

        let text = "x".repeat(2 * 1024 * 1024);
        let result = json!({
            "resultType": "complete", "taskId": "task-one", "status": "completed",
            "createdAt": "2026-09-16T00:00:00Z", "lastUpdatedAt": "2026-09-16T00:00:00Z",
            "ttlMs": 60000, "result": {"content": [{"type": "text", "text": text}]}
        });
        let payload = envelope(&result.to_string());
        let defaults = ManagedTasksLimits::default();
        for (maximum, prefix) in [
            (defaults.frame_bytes, ""),
            (payload.len(), ""),
            (payload.len(), "\u{feff}"),
        ] {
            let limits = ManagedTasksLimits::new(
                defaults.request_bytes,
                maximum,
                defaults.records,
                defaults.timeout,
            )
            .unwrap();
            let mut parser = BoundedSseParser::new(task_sse_limits(limits.frame_bytes).unwrap());
            let framed = format!(
                "{prefix}data: {}\r\n\r\n",
                std::str::from_utf8(&payload).unwrap()
            );
            let mut frames = Vec::new();
            for chunk in framed.as_bytes().chunks(4093) {
                parser
                    .push_with(chunk, |frame| {
                        frames.push(frame);
                        Ok::<(), ()>(())
                    })
                    .unwrap();
            }
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].as_bytes(), payload);
            for source in [payload.as_slice(), frames[0].as_bytes()] {
                let ManagedTaskEvent::Snapshot(snapshot) = decode_result(
                    &TaskDecoder::Get(task_id()),
                    source,
                    &RequestId::Number(2),
                    limits.frame_bytes,
                )
                .unwrap() else {
                    panic!("completed Task snapshot must remain observable");
                };
                assert_eq!(serde_json::to_value(snapshot).unwrap(), result);
                assert!(matches!(
                    decode_result(
                        &TaskDecoder::Get(task_id()),
                        source,
                        &RequestId::Number(2),
                        payload.len() - 1,
                    ),
                    Err(ManagedTasksError::InvalidResponse)
                ));
            }
        }
    }

    #[test]
    fn task_sse_framing_keeps_multiline_overhead_outside_payload_budget() {
        use crate::sse::BoundedSseParser;

        let response = json!({"jsonrpc": "2.0", "id": 2, "result": {
            "resultType": "complete", "taskId": "task-one", "status": "completed",
            "createdAt": "2026-09-16T00:00:00Z", "lastUpdatedAt": "2026-09-16T00:00:00Z",
            "ttlMs": 60000, "result": {"content": [{"type": "text", "text": "complete"}]}
        }});
        let payload = serde_json::to_string_pretty(&response).unwrap();
        let mut framed = String::new();
        for line in payload.lines() {
            use std::fmt::Write as _;
            let _ = write!(framed, "data: {line}\r\n");
        }
        framed.push_str("\r\n");
        assert!(framed.len() > payload.len() + 64);
        let mut parser = BoundedSseParser::new(task_sse_limits(payload.len()).unwrap());
        let mut frames = Vec::new();
        parser
            .push_with(framed.as_bytes(), |frame| {
                frames.push(frame);
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!(frames, vec![payload.clone()]);
        assert!(
            decode_stream_record(
                &TaskDecoder::Get(task_id()),
                payload.as_bytes(),
                &RequestId::Number(2),
                payload.len(),
                &HttpNotificationOptions::default(),
                &mut None,
            )
            .is_ok()
        );
        assert!(
            decode_stream_record(
                &TaskDecoder::Get(task_id()),
                payload.as_bytes(),
                &RequestId::Number(2),
                payload.len() - 1,
                &HttpNotificationOptions::default(),
                &mut None,
            )
            .is_err()
        );
    }

    #[test]
    fn bounded_requests_and_ambiguous_ids_fail_locally() {
        let tiny = ManagedTasksLimits::new(1, 4096, 1, Duration::from_secs(1)).unwrap();
        assert!(matches!(
            prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                ManagedTaskRequest::Get(task_id()),
                tiny
            ),
            Err(ManagedTasksError::RequestTooLarge)
        ));
        let equivalent: RequestId = serde_json::from_str("2e0").unwrap();
        assert!(ManagedTaskRequestIds::new(RequestId::Number(2), equivalent).is_err());
        assert!(
            ManagedTaskRequestIds::new(RequestId::Number(2), RequestId::String("2".to_owned()))
                .is_ok()
        );
    }

    #[test]
    fn raw_task_response_rejects_duplicate_fields_batches_and_secret_diagnostics() {
        for raw in [
            br#"{"jsonrpc":"2.0","id":2,"id":2,"result":{"resultType":"complete"}}"#.as_slice(),
            br#"[{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete"}}]"#.as_slice(),
        ] {
            assert!(response_source(raw, &RequestId::Number(2), 4096).is_err());
        }
        let error = response_source(br#"{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"secret-canary","data":"secret-canary"}}"#, &RequestId::Number(2), 4096).err().unwrap();
        assert!(matches!(error, ManagedTasksError::Remote { .. }));
        assert!(!format!("{error:?} {error}").contains("secret-canary"));
    }

    #[test]
    fn explicit_tasks_selection_is_advertised_on_discovery_without_other_extensions() {
        let metadata =
            tasks_metadata(FinalRequestMeta::new(ClientCapabilities::default())).unwrap();
        let request = discovery_request(&metadata)
            .unwrap()
            .encode_params()
            .unwrap()
            .unwrap();
        assert_eq!(
            request["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"],
            json!({TASKS_EXTENSION:{}})
        );
        let mut conflicting = FinalRequestMeta::new(ClientCapabilities::default());
        conflicting.client_capabilities =
            serde_json::from_value(json!({"extensions":{"com.example/other":{}}})).unwrap();
        assert!(matches!(
            tasks_metadata(conflicting),
            Err(ManagedTasksError::Negotiation)
        ));
    }

    #[test]
    fn managed_task_logs_require_the_operation_floor() {
        let id = RequestId::Number(2);
        let log = br#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"notice","data":"entry"}}"#;
        for level in [None, Some("warning"), Some("notice")] {
            let mut metadata = meta();
            if let Some(level) = level {
                metadata[fastmcp_protocol::FINAL_LOG_LEVEL_META_KEY] = json!(level);
            }
            let prepared = prepare(
                "https://mcp.example/mcp",
                &metadata,
                &id,
                ManagedTaskRequest::Get(task_id()),
                ManagedTasksLimits::default(),
            )
            .unwrap();
            let mut last = None;
            let event = decode_stream_record(
                &prepared.decoder,
                log,
                &id,
                log.len(),
                &prepared.options,
                &mut last,
            );
            if level == Some("notice") {
                assert!(matches!(
                    event,
                    Ok(ManagedTaskEvent::Notification(record))
                        if matches!(&*record, ServerNotification::Message(msg)
                            if msg.data == "entry")
                ));
            } else {
                assert!(matches!(event, Err(ManagedTasksError::InvalidResponse)));
            }
            assert!(last.is_none());
        }
    }

    #[test]
    fn task_stream_reuses_admitted_result_and_preserves_progress_on_refusal() {
        let decoder = TaskDecoder::Get(task_id());
        let params = json!({"_meta":{"progressToken":"owned"}});
        let options = HttpNotificationOptions::from_params(&params).unwrap();
        let mut last = None;
        let mut admit = |bytes: &[u8], id: &RequestId| {
            decode_stream_record(&decoder, bytes, id, 4096, &options, &mut last)
        };
        let id = RequestId::Number(2);
        let progress = br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"owned","progress":1.20E+4}}"#;
        assert!(matches!(
            admit(progress, &id),
            Ok(ManagedTaskEvent::Notification(_))
        ));
        let foreign = br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"other","progress":12001}}"#;
        assert!(matches!(
            admit(foreign, &id),
            Err(ManagedTasksError::InvalidProgress)
        ));
        let invalid = envelope(r#"{"resultType":"complete","status":"input_required"}"#);
        assert!(matches!(
            admit(&invalid, &RequestId::String("2".to_owned())),
            Err(ManagedTasksError::ResponseIdMismatch)
        ));
        assert!(matches!(
            admit(&invalid, &id),
            Err(ManagedTasksError::InvalidResponse)
        ));
        let duplicate = br#"{"jsonrpc":"2.0","id":2,"result":{},"res\u0075lt":{}}"#;
        assert!(matches!(
            admit(duplicate, &id),
            Err(ManagedTasksError::InvalidResponse)
        ));
        let valid = br#"{"jsonrpc":"2.0","id":2,"res\u0075lt":{"resultType":"complete","taskId":"task-one","status":"working","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000}}"#;
        assert!(matches!(
            admit(valid, &id),
            Ok(ManagedTaskEvent::Snapshot(result)) if result.task.base().task_id == task_id()
        ));
        assert_eq!(last.as_ref().unwrap().as_str(), "1.20E+4");
    }

    #[test]
    fn streamed_progress_and_task_terminal_use_the_same_protocol_boundaries() {
        let mut metadata = meta();
        metadata["progressToken"] = json!("owned");
        let prepared = prepare(
            "https://mcp.example/mcp",
            &metadata,
            &RequestId::Number(2),
            ManagedTaskRequest::CallTool {
                name: "echo".to_owned(),
                arguments: None,
            },
            ManagedTasksLimits::default(),
        )
        .unwrap();
        let mut last = None;
        let progress = |token: &str, n: u64| {
            serde_json::to_vec(&json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":token,"progress":n}})).unwrap()
        };
        assert!(matches!(
            decode_stream_record(
                &prepared.decoder,
                &progress("owned", 1),
                &RequestId::Number(2),
                4096,
                &prepared.options,
                &mut last
            ),
            Ok(ManagedTaskEvent::Notification(_))
        ));
        for (token, n) in [("other", 2), ("owned", 1)] {
            assert!(matches!(
                decode_stream_record(
                    &prepared.decoder,
                    &progress(token, n),
                    &RequestId::Number(2),
                    4096,
                    &prepared.options,
                    &mut last
                ),
                Err(ManagedTasksError::InvalidProgress)
            ));
        }
        let result = envelope(
            r#"{"resultType":"task","taskId":"task-one","status":"working","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000}"#,
        );
        assert!(matches!(
            decode_stream_record(
                &prepared.decoder,
                &result,
                &RequestId::Number(2),
                4096,
                &prepared.options,
                &mut last
            ),
            Ok(ManagedTaskEvent::ToolResult(_))
        ));
    }

    #[test]
    fn task_dispatch_refuses_revoked_credentials_on_its_first_poll() {
        use crate::http_auth::managed::{OAuthSessionPolicy, SessionInner};
        use crate::http_auth::oauth::{OAuthClient, OAuthClientConfiguration};
        use crate::http_auth::{BoundBearerCredential, CanonicalHttpUrl};
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        use asupersync::sync::Mutex;
        use std::future::{Future, poll_fn};
        use std::sync::{Arc, atomic::AtomicUsize};
        use std::task::Poll;

        RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let url = |value| CanonicalHttpUrl::parse(value).unwrap();
                let resource = url("https://mcp.example/mcp");
                let config = OAuthClientConfiguration::from_trusted_endpoints(
                    "https://issuer.example",
                    url("https://issuer.example/authorize"),
                    url("https://issuer.example/token"),
                    resource.clone(),
                    "native-client",
                    vec![],
                )
                .unwrap();
                let session = ManagedOAuthSession {
                    inner: Arc::new(SessionInner {
                        client: OAuthClient::new(config),
                        resource: resource.clone(),
                        policy: OAuthSessionPolicy::default(),
                        state: Arc::new(Mutex::new(None)),
                        closed: McpRequestCancellation::new(),
                        logout_handoff: std::sync::atomic::AtomicBool::new(false),
                        pending: AtomicUsize::new(0),
                    }),
                };
                let expiry = Instant::now() + Duration::from_secs(60);
                let bearer =
                    BoundBearerCredential::bind_with_expiry(resource.clone(), "secret", expiry)
                        .unwrap();
                let credential =
                    OAuthCredentialSnapshot::new(&bearer, &[], 1, expiry, &session.inner.closed)
                        .unwrap();
                let client = ManagedTasksClient::new(
                    session,
                    FinalRequestMeta::new(ClientCapabilities::default()),
                    ManagedTasksLimits::default(),
                )
                .unwrap();
                let wire = ModernHttpRequest::new(
                    resource.as_str(),
                    b"{}".to_vec(),
                    FINAL_PROTOCOL_VERSION,
                    TASK_GET,
                    None,
                )
                .unwrap();
                assert!(credential.authorize_request(&wire).is_ok());
                bearer.revoke();
                let cancellation = McpRequestCancellation::new();
                let mut dispatch = std::pin::pin!(client.execute_bound(
                    &cx,
                    &cancellation,
                    Time::from_nanos(u64::MAX),
                    &credential,
                    &wire,
                ));
                poll_fn(|task| match dispatch.as_mut().poll(task) {
                    Poll::Ready(Err(ManagedTasksError::Session(
                        OAuthSessionError::LoginRequired,
                    ))) => Poll::Ready(()),
                    _ => panic!(
                        "revoked Tasks credentials must fail locally before any network wait"
                    ),
                })
                .await;
                assert!(cx.checkpoint().is_ok());
                assert!(!client.session.inner.closed.is_cancel_requested());
            });
    }

    fn finite_task_call() -> ManagedTaskCall {
        use crate::http_auth::CanonicalHttpUrl;
        use crate::http_auth::managed::{OAuthSessionPolicy, SessionInner};
        use crate::http_auth::oauth::{OAuthClient, OAuthClientConfiguration};
        use asupersync::sync::Mutex;
        use std::sync::{Arc, atomic::AtomicUsize};

        let url = |value| CanonicalHttpUrl::parse(value).unwrap();
        let resource = url("https://mcp.example/mcp");
        let config = OAuthClientConfiguration::from_trusted_endpoints(
            "https://issuer.example",
            url("https://issuer.example/authorize"),
            url("https://issuer.example/token"),
            resource.clone(),
            "native-client",
            vec![],
        )
        .unwrap();
        let session = ManagedOAuthSession {
            inner: Arc::new(SessionInner {
                client: OAuthClient::new(config),
                resource,
                policy: OAuthSessionPolicy::default(),
                state: Arc::new(Mutex::new(None)),
                closed: McpRequestCancellation::new(),
                logout_handoff: std::sync::atomic::AtomicBool::new(false),
                pending: AtomicUsize::new(0),
            }),
        };
        let prepared = prepare(
            session.resource().as_str(),
            &meta(),
            &RequestId::Number(2),
            ManagedTaskRequest::CallTool {
                name: "echo".to_owned(),
                arguments: None,
            },
            ManagedTasksLimits::default(),
        )
        .unwrap();
        ManagedTaskCall {
            body: None,
            decoder: prepared.decoder,
            session,
            cancellation: McpRequestCancellation::new(),
            request_id: RequestId::Number(2),
            options: HttpNotificationOptions::default(),
            last_progress: None,
            deadline: Time::from_nanos(u64::MAX),
            expires_at: Instant::now() + Duration::from_secs(60),
            generation: 1,
            revocation: McpRequestCancellation::new(),
            limits: ManagedTasksLimits::default(),
            records: 0,
            finished: false,
        }
    }

    fn complete_task_event(call: &ManagedTaskCall) -> ManagedTaskEvent {
        decode_result(
            &call.decoder,
            &envelope(r#"{"resultType":"complete","content":[]}"#),
            &call.request_id,
            4096,
        )
        .unwrap()
    }

    #[test]
    fn finite_task_terminal_withholds_every_result_family_until_eof() {
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        use std::future::{Future, poll_fn};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Poll;

        RuntimeBuilder::current_thread().with_reactor(create_reactor().unwrap()).build().unwrap().block_on(async {
            let cx = Cx::current().unwrap();
            for result in [
                r#"{"resultType":"complete","content":[]}"#,
                r#"{"resultType":"task","taskId":"task-one","status":"working","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000}"#,
                r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"requestState":"opaque-state"}"#,
            ] {
                let mut call = finite_task_call();
                let event = decode_result(&call.decoder, &envelope(result), &call.request_id, 4096).unwrap();
                let eof = AtomicBool::new(false);
                let mut finishing = Box::pin(call.finish_terminal(&cx, event, poll_fn(|_| {
                    if eof.load(Ordering::Acquire) { Poll::Ready(Ok(None)) } else { Poll::Pending }
                })));
                poll_fn(|task| {
                    assert!(finishing.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                }).await;
                eof.store(true, Ordering::Release);
                assert!(matches!(finishing.await, Ok(ManagedTaskEvent::ToolResult(_))));
                assert!(!call.cancellation.is_cancel_requested());
                assert!(!call.session.inner.closed.is_cancel_requested());
            }
            assert!(cx.checkpoint().is_ok());
        });
    }

    #[test]
    fn finite_task_terminal_rejects_trailing_records_and_preserves_read_errors() {
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let mut call = finite_task_call();
                for trailing in [
                    r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[]}}"#,
                    r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#,
                    r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32603,"message":"secret-canary"}}"#,
                    "malformed-secret-canary",
                    "",
                ] {
                    let error = call
                        .finish_terminal(&cx, complete_task_event(&call), async {
                            Ok(Some(trailing.to_owned()))
                        })
                        .await
                        .err()
                        .unwrap();
                    assert!(matches!(error, ManagedTasksError::InvalidResponse));
                    assert!(!format!("{error:?} {error}").contains("secret-canary"));
                }
                let failed = call
                    .finish_terminal(&cx, complete_task_event(&call), async {
                        Err(OAuthSessionError::StateUnavailable)
                    })
                    .await;
                assert!(matches!(
                    failed,
                    Err(ManagedTasksError::Session(
                        OAuthSessionError::StateUnavailable
                    ))
                ));
                assert!(
                    call.finish_terminal(&cx, complete_task_event(&call), async { Ok(None) })
                        .await
                        .is_ok()
                );
            });
    }

    #[test]
    fn finite_task_terminal_keeps_expiry_deadline_and_owner_checks_live() {
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let mut expired = finite_task_call();
                expired.expires_at = Instant::now();
                assert!(matches!(
                    expired
                        .finish_terminal(&cx, complete_task_event(&expired), async { Ok(None) })
                        .await,
                    Err(ManagedTasksError::Session(OAuthSessionError::LoginRequired))
                ));

                let mut timed = finite_task_call();
                timed.deadline = deadline_after(&cx, Duration::from_millis(20)).unwrap();
                assert!(matches!(
                    timed
                        .finish_terminal(&cx, complete_task_event(&timed), std::future::pending())
                        .await,
                    Err(ManagedTasksError::Session(OAuthSessionError::TimedOut))
                ));

                let mut cancelled = finite_task_call();
                let request_cancel = cancelled.cancellation.clone();
                assert!(matches!(
                    cancelled
                        .finish_terminal(&cx, complete_task_event(&cancelled), async {
                            request_cancel.cancel();
                            Ok(None)
                        })
                        .await,
                    Err(ManagedTasksError::Session(OAuthSessionError::Cancelled))
                ));
                assert!(!cancelled.session.inner.closed.is_cancel_requested());

                let mut closed = finite_task_call();
                let session_close = closed.session.inner.closed.clone();
                assert!(matches!(
                    closed
                        .finish_terminal(&cx, complete_task_event(&closed), async {
                            session_close.cancel();
                            Ok(None)
                        })
                        .await,
                    Err(ManagedTasksError::Session(OAuthSessionError::Closed))
                ));
                assert!(!closed.cancellation.is_cancel_requested());
                assert!(cx.checkpoint().is_ok());
            });
    }

    #[test]
    fn dropping_finite_task_terminal_drops_the_owned_read_without_cancelling_siblings() {
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        use std::future::{Future, poll_fn};
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::task::Poll;
        struct OwnedRead(Arc<AtomicBool>);
        impl Future for OwnedRead {
            type Output = Result<Option<String>, OAuthSessionError>;
            fn poll(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> Poll<Self::Output> {
                Poll::Pending
            }
        }
        impl Drop for OwnedRead {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let mut call = finite_task_call();
                let dropped = Arc::new(AtomicBool::new(false));
                let mut finishing = Box::pin(call.finish_terminal(
                    &cx,
                    complete_task_event(&call),
                    OwnedRead(Arc::clone(&dropped)),
                ));
                poll_fn(|task| {
                    assert!(finishing.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                drop(finishing);
                assert!(dropped.load(Ordering::Acquire));
                assert!(!call.cancellation.is_cancel_requested());
                assert!(!call.session.inner.closed.is_cancel_requested());
                assert!(cx.checkpoint().is_ok());
            });
    }

    #[test]
    fn lifecycle_routing_and_exact_sse_payloads_use_the_same_method_owned_identity() {
        use crate::sse::BoundedSseParser;
        for (request, result) in [
            (
                ManagedTaskRequest::Get(task_id()),
                r#"{"resultType":"complete","taskId":"task-one","status":"working","createdAt":"2026-09-16T00:00:00Z","lastUpdatedAt":"2026-09-16T00:00:00Z","ttlMs":60000}"#,
            ),
            (
                ManagedTaskRequest::Cancel(task_id()),
                r#"{"resultType":"complete"}"#,
            ),
            (
                ManagedTaskRequest::Update {
                    task: Box::new(input_task()),
                    input_responses: serde_json::from_value(json!({"roots":{"roots":[]}})).unwrap(),
                },
                r#"{"resultType":"complete"}"#,
            ),
        ] {
            let prepared = prepare(
                "https://mcp.example/mcp",
                &meta(),
                &RequestId::Number(2),
                request,
                ManagedTasksLimits::default(),
            )
            .unwrap();
            let body: Value = serde_json::from_slice(prepared.wire.body()).unwrap();
            let headers = prepared.wire.headers();
            let mirrors: Vec<_> = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("mcp-name"))
                .collect();
            assert_eq!(mirrors.len(), 1);
            assert_eq!(body["params"]["taskId"], "task-one");
            assert_eq!(
                fastmcp_protocol::http_headers::decode_mcp_header_value(mirrors[0].1.as_bytes())
                    .unwrap(),
                "task-one"
            );
            assert_eq!(prepared.wire.target(), "https://mcp.example/mcp");
            let payload = envelope(result);
            let framed = format!("data: {}\r\n\r\n", std::str::from_utf8(&payload).unwrap());
            for split in 0..=framed.len() {
                let mut parser = BoundedSseParser::new(task_sse_limits(payload.len()).unwrap());
                let mut frames = Vec::new();
                let mut accept = |frame: String| {
                    frames.push(frame);
                    Ok::<(), ()>(())
                };
                parser
                    .push_with(&framed.as_bytes()[..split], &mut accept)
                    .unwrap();
                parser
                    .push_with(&framed.as_bytes()[split..], &mut accept)
                    .unwrap();
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].as_bytes(), payload);
                assert!(
                    decode_stream_record(
                        &prepared.decoder,
                        frames[0].as_bytes(),
                        &RequestId::Number(2),
                        payload.len(),
                        &prepared.options,
                        &mut None
                    )
                    .is_ok()
                );
                assert!(
                    decode_stream_record(
                        &prepared.decoder,
                        frames[0].as_bytes(),
                        &RequestId::Number(3),
                        payload.len(),
                        &prepared.options,
                        &mut None
                    )
                    .is_err()
                );
                assert!(
                    decode_stream_record(
                        &prepared.decoder,
                        frames[0].as_bytes(),
                        &RequestId::Number(2),
                        payload.len() - 1,
                        &prepared.options,
                        &mut None
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn lifecycle_encoder_refuses_a_conflicting_or_missing_task_mirror_source() {
        for method in [TASK_GET, TASK_UPDATE, TASK_CANCEL] {
            let params = json!({"taskId":"task-one"});
            assert!(
                encode_request(
                    "https://mcp.example/mcp",
                    method,
                    &RequestId::Number(2),
                    params.clone(),
                    None,
                    4096
                )
                .is_ok()
            );
            assert!(matches!(
                encode_request(
                    "https://mcp.example/mcp",
                    method,
                    &RequestId::Number(2),
                    params,
                    Some("task-two".to_owned()),
                    4096
                ),
                Err(ManagedTasksError::InvalidRequest)
            ));
            for params in [json!({}), json!({"taskId":null}), json!({"taskId":""})] {
                assert!(matches!(
                    encode_request(
                        "https://mcp.example/mcp",
                        method,
                        &RequestId::Number(2),
                        params,
                        None,
                        4096
                    ),
                    Err(ManagedTasksError::InvalidRequest)
                ));
            }
        }
        let discover = encode_request(
            "https://mcp.example/mcp",
            "server/discover",
            &RequestId::Number(1),
            json!({"_meta":meta()}),
            None,
            4096,
        )
        .unwrap();
        assert!(
            !discover
                .headers()
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("mcp-name"))
        );
    }

    fn header_client() -> ManagedTasksClient {
        ManagedTasksClient::new(
            finite_task_call().session,
            FinalRequestMeta::new(ClientCapabilities::default()),
            ManagedTasksLimits::default(),
        )
        .unwrap()
    }

    fn reviewed_headers(resource: &str) -> Arc<ReviewedToolHeaders> {
        Arc::new(
            ReviewedToolHeaders::new(
                fastmcp_core::CanonicalHttpUrl::parse(resource).unwrap(),
                "echo",
                json!({"type":"object","properties":{
                    "region":{"type":"string","x-mcp-header":"Region"},
                    "count":{"type":"integer","x-mcp-header":"Count"},
                    "enabled":{"type":"boolean","x-mcp-header":"Enabled"},
                    "secret":{"type":"string","writeOnly":true}
                }}),
                |_| true,
            )
            .unwrap(),
        )
    }

    fn header_ids() -> ManagedTaskRequestIds {
        ManagedTaskRequestIds::new(RequestId::Number(1), RequestId::Number(2)).unwrap()
    }

    fn header_fields(wire: &ModernHttpRequest) -> std::collections::BTreeMap<String, String> {
        wire.headers()
            .into_iter()
            .filter(|(name, _)| name.starts_with("Mcp-Param-"))
            .map(|(name, value)| {
                let value =
                    fastmcp_protocol::http_headers::decode_mcp_header_value(value.as_bytes())
                        .unwrap();
                (name, value)
            })
            .collect()
    }

    #[test]
    fn reviewed_task_rounds_project_the_final_body_without_disclosing_state_or_secrets() {
        let plain = header_client();
        let client = plain
            .clone()
            .with_reviewed_tool_headers(reviewed_headers("https://mcp.example/mcp"))
            .unwrap();
        for continuation in [false, true] {
            let arguments = json!({"region":"north/λ%","count":42,"enabled":false,
                "secret":"body-only-canary"});
            let mut prepared = prepare(
                client.session.resource().as_str(),
                &client.metadata,
                &RequestId::Number(2),
                ManagedTaskRequest::CallTool {
                    name: "echo".to_owned(),
                    arguments: Some(arguments),
                },
                client.limits,
            )
            .unwrap();
            if continuation {
                let TaskDecoder::Tool(core) = &prepared.decoder else {
                    panic!("tool decoder")
                };
                let mut params = core.encode_params().unwrap().unwrap();
                params["requestState"] = json!("sealed-state-canary");
                params["inputResponses"] = json!({"roots":{"roots":[]}});
                prepared.decoder = TaskDecoder::Tool(Box::new(
                    CoreRequest::decode(ProtocolEra::Modern2026, "tools/call", Some(&params))
                        .unwrap(),
                ));
                prepared.wire = encode_request(
                    client.session.resource().as_str(),
                    "tools/call",
                    &RequestId::Number(2),
                    params,
                    Some("echo".to_owned()),
                    client.limits.request_bytes,
                )
                .unwrap();
            }
            let original = prepared.wire.body().to_vec();
            let round = client
                .clone()
                .prepare_round(header_ids(), prepared)
                .unwrap();
            assert_eq!(round.prepared.wire.body(), original);
            assert_eq!(
                header_fields(&round.prepared.wire),
                std::collections::BTreeMap::from([
                    ("Mcp-Param-Region".to_owned(), "north/λ%".to_owned()),
                    ("Mcp-Param-Count".to_owned(), "42".to_owned()),
                    ("Mcp-Param-Enabled".to_owned(), "false".to_owned()),
                ])
            );
            assert!(header_fields(&round.discover_wire).is_empty());
            for wire in [&round.prepared.wire, &round.discover_wire] {
                assert!(
                    !wire
                        .headers()
                        .iter()
                        .any(|(_, value)| value.contains("body-only-canary")
                            || value.contains("sealed-state-canary"))
                );
            }
            let discover: Value = serde_json::from_slice(round.discover_wire.body()).unwrap();
            assert!(discover["params"].get("requestState").is_none());
            assert!(discover["params"].get("inputResponses").is_none());
        }
        let prepared = prepare(
            plain.session.resource().as_str(),
            &plain.metadata,
            &RequestId::Number(2),
            ManagedTaskRequest::CallTool {
                name: "echo".to_owned(),
                arguments: Some(json!({"region":"eu"})),
            },
            plain.limits,
        )
        .unwrap();
        assert!(
            header_fields(
                &plain
                    .prepare_round(header_ids(), prepared)
                    .unwrap()
                    .prepared
                    .wire
            )
            .is_empty()
        );
    }

    #[test]
    fn reviewed_task_clients_keep_lifecycle_operations_unprojected_and_bound() {
        let client = header_client()
            .with_reviewed_tool_headers(reviewed_headers("https://mcp.example/mcp"))
            .unwrap();
        for request in [
            ManagedTaskRequest::Get(task_id()),
            ManagedTaskRequest::Cancel(task_id()),
            ManagedTaskRequest::Update {
                task: Box::new(input_task()),
                input_responses: serde_json::from_value(json!({"roots":{"roots":[]}})).unwrap(),
            },
        ] {
            let prepared = prepare(
                client.session.resource().as_str(),
                &client.metadata,
                &RequestId::Number(2),
                request,
                client.limits,
            )
            .unwrap();
            let original = prepared.wire.body().to_vec();
            let round = client.prepare_round(header_ids(), prepared).unwrap();
            assert_eq!(round.prepared.wire.body(), original);
            assert!(header_fields(&round.prepared.wire).is_empty());
            assert!(header_fields(&round.discover_wire).is_empty());
            assert!(
                round
                    .prepared
                    .wire
                    .headers()
                    .iter()
                    .any(|(name, value)| name.eq_ignore_ascii_case("mcp-name")
                        && value == "task-one")
            );
        }
        assert!(matches!(
            header_client()
                .with_reviewed_tool_headers(reviewed_headers("https://mcp.example/other")),
            Err(ManagedTasksError::ParameterHeaders(
                ToolHeaderDispatchError::TargetMismatch
            ))
        ));
        assert!(matches!(
            client
                .clone()
                .with_reviewed_tool_headers(reviewed_headers("https://mcp.example/mcp")),
            Err(ManagedTasksError::ParameterHeaders(
                ToolHeaderDispatchError::AlreadyProjected
            ))
        ));
    }

    #[test]
    fn reviewed_task_projection_refuses_bad_operations_before_credential_acquisition() {
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let client = header_client()
                    .with_reviewed_tool_headers(reviewed_headers("https://mcp.example/mcp"))
                    .unwrap();
                let cancellation = McpRequestCancellation::new();
                for (name, arguments) in [
                    ("other", json!({"region":"eu"})),
                    ("echo", json!({"count":"not-a-number-canary"})),
                    ("echo", json!({"enabled":{"not":"a boolean"}})),
                ] {
                    let mut request = Box::pin(client.request_with_cancellation(
                        &cx,
                        &cancellation,
                        header_ids(),
                        ManagedTaskRequest::CallTool {
                            name: name.to_owned(),
                            arguments: Some(arguments),
                        },
                    ));
                    poll_fn(|task| match request.as_mut().poll(task) {
                        Poll::Ready(Err(ManagedTasksError::ParameterHeaders(error))) => {
                            assert!(!format!("{error:?} {error}").contains("canary"));
                            Poll::Ready(())
                        }
                        _ => panic!("projection must fail before requesting the absent credential"),
                    })
                    .await;
                }
                assert!(!cancellation.is_cancel_requested());
                assert!(!client.session.inner.closed.is_cancel_requested());
                assert!(cx.checkpoint().is_ok());
                let prepared = prepare(
                    client.session.resource().as_str(),
                    &client.metadata,
                    &RequestId::Number(2),
                    ManagedTaskRequest::CallTool {
                        name: "echo".to_owned(),
                        arguments: Some(json!({"count":7})),
                    },
                    client.limits,
                )
                .unwrap();
                let valid = client.prepare_round(header_ids(), prepared).unwrap();
                assert_eq!(
                    header_fields(&valid.prepared.wire)
                        .get("Mcp-Param-Count")
                        .map(String::as_str),
                    Some("7")
                );
            });
    }
}

#[cfg(all(test, feature = "native-tls-roots"))]
mod lifecycle_tests;
