//! Transport-neutral request execution and response correlation.
//!
//! This module owns the correlation rules that are independent of a concrete
//! MCP transport. A transport supplies typed JSON-RPC frames; the executor
//! commits requests, preserves out-of-order final responses for their exact
//! owners, retains bounded tombstones for retired owners, and never turns
//! malformed peer ingress into a peer-directed JSON-RPC response.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ops::ControlFlow;
#[cfg(feature = "tasks")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, Weak};
use std::time::{Duration, Instant};

use asupersync::Cx;
use fastmcp_core::{
    McpError, McpErrorCode, McpRequestCancellation, McpResult, OperatorCorrelationCapacity,
    OperatorExecutorCapacity, OperatorExecutorSnapshot, OperatorExecutorState, OperatorProfile,
    OperatorRequestCapacity, OperatorSnapshot, OperatorSnapshotError, OperatorSnapshotSource,
    Sha256Digest, sha256_bounded,
};
use fastmcp_protocol::common_types::ExactNonNegativeJsonNumber;
#[cfg(feature = "tasks")]
use fastmcp_protocol::methods::NOTIFICATIONS_SUBSCRIPTIONS_ACKNOWLEDGED;
use fastmcp_protocol::methods::{
    FINAL_2026_07_28_METHODS, Final2026EnvelopeKind, Final2026Peer, INITIALIZE,
    LEGACY_2024_11_05_METHODS, Legacy2024Direction, Legacy2024EnvelopeKind, SUBSCRIPTIONS_LISTEN,
    TOOLS_CALL, validate_legacy_2024_11_05_method_params,
};
use fastmcp_protocol::protocol_policy::ProtocolEra;
#[cfg(feature = "tasks")]
use fastmcp_protocol::tasks_extension::{
    CancelTaskParams, CancelTaskResult, GetTaskParams, GetTaskResult, TASK_STATUS_NOTIFICATION,
    Task, TaskId, TaskInputLedger, TaskMethodRequest, TaskStatusNotification, UpdateTaskParams,
    UpdateTaskResult, task_subscription_ids,
};
use fastmcp_protocol::{
    CancellationSender, CancellationWireMessage, CancelledParams, CoreDispatchError, CoreRequest,
    CoreResult, CoreResultDiscriminatorPolicy, CorrelationKey, DecodedResult, ExactJsonValue,
    FinalCancelledNotificationParams, FinalCoreResult, JsonRpcMessage, JsonRpcRequest,
    JsonRpcResponse, ProgressMarker, RawJsonTopLevel, RequestId, ResultPeerDiagnostic,
    ResultPeerEra, ServerNotification, admit_raw_json_for_value, decode_peer_cache_ttl,
    decode_peer_result,
};
#[cfg(feature = "tasks")]
use fastmcp_protocol::{
    FINAL_SUBSCRIPTION_ID_META_KEY, FinalSubscriptionsAcknowledgedNotificationParams,
    FinalSubscriptionsListenParams, SubscriptionFilter,
};
use fastmcp_transport::{ReceivedTransportFrame, Transport, TransportError, TransportSendError};
use serde_json::Value;

#[cfg(feature = "tasks")]
use crate::StdioTaskSubscriptionEvent;
use crate::session::ClientExtensionResultAdmission;
use crate::{
    RequestTimeoutPolicy, RequestTimeoutSource, SubscriptionTimeoutPolicy, request_timeout_error,
    transport_error_to_mcp,
};

/// Admission retained while a native asynchronous writer publishes one frame.
/// The prepared request owns its correlation slot, but its response clocks do
/// not start until the writer reports a complete, flushed frame.
pub(crate) enum ExternalExecutionPolicy {
    Request(RequestTimeoutPolicy),
    Extension(RequestTimeoutPolicy, ClientExtensionResultAdmission),
    Subscription(SubscriptionTimeoutPolicy),
}

/// A reserved writer either finishes admission or returns the untouched
/// document for the next capacity turn. No payload copy is needed for retry.
pub(crate) type Publication<T> = ControlFlow<T, JsonRpcRequest>;

/// Exact queue ownership retained across a native asynchronous control write.
pub(crate) enum PreparedExternalControl {
    Cancellation {
        request_id: RequestId,
        generation: u64,
        message: Box<JsonRpcMessage>,
    },
    Rejection(Arc<JsonRpcMessage>),
}

impl PreparedExternalControl {
    pub(crate) fn message(&self) -> &JsonRpcMessage {
        match self {
            Self::Cancellation { message, .. } => message.as_ref(),
            Self::Rejection(message) => message.as_ref(),
        }
    }
}

/// Bounded compatibility diagnostic for a peer's final cache TTL.
pub use fastmcp_protocol::PeerCacheTtlDeviation as FinalCacheTtlDiagnostic;

/// Default maximum number of active request owners.
pub const DEFAULT_MAX_IN_FLIGHT_EXECUTIONS: usize = 1_024;
/// Default maximum number of retained response correlations.
pub const DEFAULT_MAX_RESPONSE_CORRELATIONS: usize = 4_096;
/// Default period for retaining a retired execution's exact response ID.
pub const DEFAULT_TOMBSTONE_RETENTION: Duration = Duration::from_mins(10);

pub(super) const MAX_RETAINED_PEER_ACTIVITY: usize = 1_024;
// Allow a full transport frame in any one queue. Unowned notifications and
// unmatched replies have separate budgets so neither can starve live streams.
const MAX_PEER_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_REQUEST_STREAM_BYTES: usize = 32 * 1024 * 1024;

// Task data can contain a complete result; it is not a small lifetime-control
// message. Bound both one listener and all listeners sharing this executor.
#[cfg(feature = "tasks")]
const MAX_TASK_SUBSCRIPTION_QUEUED_EVENTS: usize = 256;
#[cfg(feature = "tasks")]
const MAX_TASK_SUBSCRIPTION_EVENT_BYTES: usize = 8 * 1024 * 1024;
#[cfg(feature = "tasks")]
const MAX_TASK_SUBSCRIPTION_QUEUED_BYTES: usize = 9 * 1024 * 1024;
#[cfg(feature = "tasks")]
const MAX_TASK_SUBSCRIPTION_TOTAL_BYTES: usize = 64 * 1024 * 1024;

// Observation identities are process-local counters, never transport addresses,
// peer identifiers, or request generations. Exhaustion disables observation of
// new executors without changing their protocol admission or execution.
static NEXT_EXECUTOR_OPERATOR_GENERATION: AtomicU64 = AtomicU64::new(1);

fn reserve_operator_generation(next: &AtomicU64) -> Option<u64> {
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |generation| {
        generation.checked_add(1)
    })
    .ok()
}

/// Minimum automatic-pagination page bound admitted by CLT-01 B.
pub const MIN_AUTOMATIC_PAGINATION_PAGES: usize = 1_000;
/// Minimum automatic-pagination item bound admitted by CLT-01 B.
pub const MIN_AUTOMATIC_PAGINATION_ITEMS: usize = 100_000;
/// Minimum automatic-pagination decoded-byte bound admitted by CLT-01 B.
pub const MIN_AUTOMATIC_PAGINATION_DECODED_BYTES: usize = 256 * 1024 * 1024;
/// Minimum automatic-pagination deadline admitted by CLT-01 B.
pub const MIN_AUTOMATIC_PAGINATION_DEADLINE: Duration = Duration::from_mins(5);
/// Hard automatic-pagination page ceiling.
pub const MAX_AUTOMATIC_PAGINATION_PAGES: usize = 10_000;
/// Hard automatic-pagination item ceiling.
pub const MAX_AUTOMATIC_PAGINATION_ITEMS: usize = 1_000_000;
/// Hard automatic-pagination decoded-byte ceiling.
pub const MAX_AUTOMATIC_PAGINATION_DECODED_BYTES: usize = 2 * 1024 * 1024 * 1024;
/// Hard automatic-pagination deadline ceiling.
pub const MAX_AUTOMATIC_PAGINATION_DEADLINE: Duration = Duration::from_mins(30);
const CLT_01_A_MANIFEST_ROWS: &str = concat!(
    "CLT-01-A\n",
    "01 reordered correlated finals\n",
    "02 duplicate response ID\n",
    "03 unknown late tombstoned ID\n",
    "04 notification interleaving\n",
    "05 malformed peer ingress without reverse response\n",
    "06 typed complete input-required result siblings\n",
    "07 send queue backpressure\n",
    "08 connection-loss waiter fanout\n",
    "pending correlation_key request_id execution_generation request_state send_committed idle_deadline absolute_deadline terminal_state cancellation_committed tombstone_generation\n",
);
const CLT_01_B_MANIFEST_ROWS: &str = concat!(
    "CLT-01-B\n",
    "09 explicit caller cancellation/drop\n",
    "10 idle expiry and exact matching-progress reset\n",
    "11 non-resettable absolute expiry under progress/log/keepalive flood\n",
    "12 final-response/caller-cancel/timeout/connection-loss same-tick race\n",
    "13 reverse request and streaming notification ordering\n",
    "14 opaque pagination empty/repeated/absent cursors plus page/item/byte/deadline bounds\n",
    "15 shutdown/connection-close cleanup\n",
    "terminal_state terminal_reason final_delivered cancellation_committed cancellation_transport_attempts local_cancellation_event waiter_release tombstone\n",
);

/// Bounds for one multi-round model-request tool retry (MRTR) operation.
///
/// The caller chooses the operation's absolute deadline separately. These
/// bounds limit only how many input-required continuations and total supplied
/// input values that operation may admit before it sends another request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MrtrDriverLimits {
    max_continuation_rounds: usize,
    max_total_input_responses: usize,
}

impl MrtrDriverLimits {
    /// Creates validated MRTR continuation bounds.
    ///
    /// Both bounds must be nonzero. A continuation round is one peer
    /// `input_required` result followed by one possible caller retry.
    pub(crate) fn new(
        max_continuation_rounds: usize,
        max_total_input_responses: usize,
    ) -> McpResult<Self> {
        if max_continuation_rounds == 0 {
            return Err(McpError::invalid_params(
                "MRTR continuation-round limit must be at least one",
            ));
        }
        if max_total_input_responses == 0 {
            return Err(McpError::invalid_params(
                "MRTR total input-response limit must be at least one",
            ));
        }
        Ok(Self {
            max_continuation_rounds,
            max_total_input_responses,
        })
    }
}

/// Caller-owned state for one bounded multi-round MRTR operation.
///
/// This type deliberately does not own transport state or spawn work. The
/// stdio client keeps transport ownership while this driver makes the caller's
/// cancellation context, one absolute deadline, and the continuation/input
/// counters explicit at every retry boundary.
#[derive(Debug)]
pub(crate) struct MrtrDriver<'cx> {
    cx: &'cx Cx,
    deadline: Instant,
    limits: MrtrDriverLimits,
    continuation_rounds: usize,
    total_input_responses: usize,
    pub(crate) requested_sampling_tokens: u64,
}

impl<'cx> MrtrDriver<'cx> {
    /// Starts one MRTR operation using exactly the supplied caller context and
    /// absolute deadline.
    pub(crate) fn new(cx: &'cx Cx, deadline: Instant, limits: MrtrDriverLimits) -> McpResult<Self> {
        let driver = Self {
            cx,
            deadline,
            limits,
            continuation_rounds: 0,
            total_input_responses: 0,
            requested_sampling_tokens: 0,
        };
        driver.before_request()?;
        Ok(driver)
    }

    /// Returns the operation-wide absolute deadline.
    #[must_use]
    pub(crate) const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Checks caller cancellation and the operation-wide deadline before a
    /// request can be committed.
    pub(crate) fn before_request(&self) -> McpResult<()> {
        if self.cx.checkpoint().is_err() {
            return Err(McpError::request_cancelled());
        }
        if Instant::now() >= self.deadline {
            return Err(McpError::internal_error(
                "MRTR operation absolute deadline elapsed",
            ));
        }
        Ok(())
    }

    /// Admits one peer `input_required` continuation before the callback is
    /// invoked. This prevents a callback effect or another wire request after
    /// the configured round bound has been reached.
    pub(crate) fn begin_continuation(&mut self) -> McpResult<()> {
        self.before_request()?;
        let continuation_rounds = self.continuation_rounds.checked_add(1).ok_or_else(|| {
            McpError::internal_error("MRTR continuation-round counter overflowed")
        })?;
        if continuation_rounds > self.limits.max_continuation_rounds {
            return Err(McpError::invalid_params(
                "MRTR continuation-round limit exceeded",
            ));
        }
        self.continuation_rounds = continuation_rounds;
        Ok(())
    }

    /// Admits the response entries selected for the current continuation.
    ///
    /// A state-only continuation supplies zero entries and is therefore
    /// admitted as long as the caller has not exceeded the round limit.
    pub(crate) fn admit_input_responses(&mut self, input_response_count: usize) -> McpResult<()> {
        self.before_request()?;
        let total_input_responses = self
            .total_input_responses
            .checked_add(input_response_count)
            .ok_or_else(|| {
                McpError::internal_error("MRTR total input-response counter overflowed")
            })?;
        if total_input_responses > self.limits.max_total_input_responses {
            return Err(McpError::invalid_params(
                "MRTR total input-response limit exceeded",
            ));
        }
        self.total_input_responses = total_input_responses;
        self.before_request()
    }
}

/// A client-authored JSON-RPC request that expects one final response.
pub type Request = JsonRpcRequest;

/// Returns the canonical CLT-01 A case-and-pending-record manifest digest.
///
/// The manifest is an executable acceptance input, not a source-file hash: it
/// binds the public executor's ordered groups 01–08 and every observable
/// pending-map field exercised by the public-surface tests.
#[must_use]
pub fn clt_01_a_manifest_digest() -> Sha256Digest {
    sha256_bounded(
        CLT_01_A_MANIFEST_ROWS.as_bytes(),
        CLT_01_A_MANIFEST_ROWS.len(),
    )
    .expect("the fixed CLT-01 A manifest is within its exact byte bound")
}

/// Returns the canonical CLT-01 B lifecycle-and-pagination manifest digest.
///
/// The digest binds ordered groups 09–15 and the terminal predicate; it is
/// deliberately a fixed acceptance input rather than a hash of this source.
#[must_use]
pub fn clt_01_b_manifest_digest() -> Sha256Digest {
    sha256_bounded(
        CLT_01_B_MANIFEST_ROWS.as_bytes(),
        CLT_01_B_MANIFEST_ROWS.len(),
    )
    .expect("the fixed CLT-01 B manifest is within its exact byte bound")
}

/// Decodes a core response through the exact request and negotiated-era type.
///
/// The request owns the method-specific result shape, so this cannot conflate a
/// final `tools/call` response with a legacy result or with another core
/// method's complete payload. The caller owns connection policy after a peer
/// violates this contract.
pub(crate) fn decode_core_result_from_source(
    request: &CoreRequest,
    result: &Value,
    result_source: Option<&str>,
) -> McpResult<CoreResult> {
    decode_admitted_core_result(request, result, result_source, None)
}

fn decode_admitted_core_result(
    request: &CoreRequest,
    result: &Value,
    result_source: Option<&str>,
    diagnostic: Option<FinalCacheTtlDiagnostic>,
) -> McpResult<CoreResult> {
    // Compare the original values before repairing a TTL. Replacing the TTL
    // on both sides first would hide a mismatched response source.
    let encoded = match result_source {
        Some(source) => {
            let admitted: Value = serde_json::from_str(source).map_err(|_| {
                McpError::invalid_request("Peer core result source is not valid JSON")
            })?;
            if &admitted != result {
                return Err(McpError::invalid_request(
                    "Peer core result source differs from its typed response",
                ));
            }
            Cow::Borrowed(source)
        }
        None => Cow::Owned(serde_json::to_string(result).map_err(|_| {
            McpError::invalid_request(
                "Peer core result could not be encoded for protocol admission",
            )
        })?),
    };
    let encoded = normalize_final_cache_ttl_source(&encoded, diagnostic)?;
    request
        .decode_result(&encoded)
        .map_err(|_| McpError::invalid_request("Peer core result failed protocol decoding"))
}

/// Decodes a core result while applying the final cache-TTL compatibility rule
/// at the client ingress boundary. Missing or negative integer peer TTLs are
/// normalized to zero freshness and reported through a bounded local
/// diagnostic. All other malformed shapes continue through strict protocol
/// decoding unchanged.
pub(crate) fn decode_core_result_with_cache_ttl_from_source(
    request: &CoreRequest,
    result: &Value,
    result_source: Option<&str>,
) -> McpResult<(CoreResult, Option<FinalCacheTtlDiagnostic>)> {
    let diagnostic = tolerant_final_cache_ttl(request, result)?;
    decode_admitted_core_result(request, result, result_source, diagnostic)
        .map(|result| (result, diagnostic))
}

/// Decode an already correlated success for a caller that owns its result
/// and has no shared cache diagnostic queue. Keep the response-aware decoder
/// for ordinary results, including ID-bound subscription terminals.
pub(crate) fn decode_core_response_with_cache_ttl(
    request: &CoreRequest,
    response: &JsonRpcResponse,
    source: &str,
) -> Result<CoreResult, CoreDispatchError> {
    let invalid = || CoreDispatchError::InvalidResult {
        era: request.era(),
        method: request.method(),
    };
    if response.id.is_none() || response.error.is_some() {
        return Err(invalid());
    }
    let result = response.result.as_ref().ok_or_else(invalid)?;
    let Some(reason) = tolerant_final_cache_ttl(request, result).map_err(|_| invalid())? else {
        return request.decode_response_result(response, source);
    };
    let mut decoded = decode_admitted_core_result(request, result, Some(source), Some(reason))
        .map_err(|_| invalid())?;
    let CoreResult::Final(
        FinalCoreResult::ToolsList { diagnostic, .. }
        | FinalCoreResult::ResourcesList { diagnostic, .. }
        | FinalCoreResult::ResourceTemplatesList { diagnostic, .. }
        | FinalCoreResult::ResourcesRead { diagnostic, .. }
        | FinalCoreResult::PromptsList { diagnostic, .. },
    ) = &mut decoded
    else {
        return Err(invalid());
    };
    *diagnostic = Some(match (*diagnostic, reason) {
        (None, FinalCacheTtlDiagnostic::Missing) => ResultPeerDiagnostic::PeerMissingCacheTtl,
        (None, FinalCacheTtlDiagnostic::Negative) => ResultPeerDiagnostic::PeerNegativeCacheTtl,
        (Some(ResultPeerDiagnostic::ModernMissingResultType), reason) => {
            ResultPeerDiagnostic::ModernMissingResultTypeWithCacheTtlDeviation(reason)
        }
        _ => return Err(invalid()),
    });
    Ok(decoded)
}

fn normalize_final_cache_ttl_source(
    source: &str,
    diagnostic: Option<FinalCacheTtlDiagnostic>,
) -> McpResult<Cow<'_, str>> {
    match diagnostic {
        None => Ok(Cow::Borrowed(source)),
        Some(FinalCacheTtlDiagnostic::Missing) => {
            let end = source.trim_end().len();
            let Some(close) = end
                .checked_sub(1)
                .filter(|index| source.as_bytes()[*index] == b'}')
            else {
                return Err(McpError::invalid_request(
                    "Peer cacheable result source is not an object",
                ));
            };
            let open = source.find('{').ok_or_else(|| {
                McpError::invalid_request("Peer cacheable result is not an object")
            })?;
            let separator = if source[open + 1..close].trim().is_empty() {
                ""
            } else {
                ","
            };
            Ok(Cow::Owned(format!(
                "{}{}\"ttlMs\":0{}",
                &source[..close],
                separator,
                &source[close..]
            )))
        }
        Some(FinalCacheTtlDiagnostic::Negative) => {
            let range = top_level_json_member_value_range(source, "ttlMs").ok_or_else(|| {
                McpError::invalid_request("Peer cache TTL source member could not be located")
            })?;
            let mut normalized = String::with_capacity(source.len());
            normalized.push_str(&source[..range.start]);
            normalized.push('0');
            normalized.push_str(&source[range.end..]);
            Ok(Cow::Owned(normalized))
        }
    }
}

fn top_level_json_member_value_range(
    source: &str,
    expected_name: &str,
) -> Option<std::ops::Range<usize>> {
    let bytes = source.as_bytes();
    let mut cursor = bytes.iter().position(|byte| !byte.is_ascii_whitespace())?;
    if bytes.get(cursor) != Some(&b'{') {
        return None;
    }
    cursor += 1;
    loop {
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b'}') {
            return None;
        }
        let key_start = cursor;
        let key_end = json_string_end(bytes, cursor)?;
        let key: String = serde_json::from_str(&source[key_start..key_end]).ok()?;
        cursor = key_end;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b':') {
            return None;
        }
        cursor += 1;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        let value_start = cursor;
        let value_end = json_value_end(bytes, cursor)?;
        if key == expected_name {
            return Some(value_start..value_end);
        }
        cursor = value_end;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        match bytes.get(cursor) {
            Some(b',') => cursor += 1,
            Some(b'}') => return None,
            _ => return None,
        }
    }
}

fn json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut cursor = start + 1;
    while let Some(byte) = bytes.get(cursor) {
        match byte {
            b'"' => return Some(cursor + 1),
            b'\\' => cursor = cursor.checked_add(2)?,
            _ => cursor += 1,
        }
    }
    None
}

fn json_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) == Some(&b'"') {
        return json_string_end(bytes, start);
    }
    if matches!(bytes.get(start), Some(b'{' | b'[')) {
        let mut stack = vec![*bytes.get(start)?];
        let mut cursor = start + 1;
        while let Some(byte) = bytes.get(cursor) {
            match byte {
                b'"' => cursor = json_string_end(bytes, cursor)?,
                b'{' | b'[' => {
                    stack.push(*byte);
                    cursor += 1;
                }
                b'}' if stack.last() == Some(&b'{') => {
                    stack.pop();
                    cursor += 1;
                    if stack.is_empty() {
                        return Some(cursor);
                    }
                }
                b']' if stack.last() == Some(&b'[') => {
                    stack.pop();
                    cursor += 1;
                    if stack.is_empty() {
                        return Some(cursor);
                    }
                }
                _ => cursor += 1,
            }
        }
        return None;
    }
    let mut cursor = start;
    while !matches!(bytes.get(cursor), None | Some(b',' | b'}')) {
        cursor += 1;
    }
    let mut end = cursor;
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    (end > start).then_some(end)
}

fn tolerant_final_cache_ttl(
    request: &CoreRequest,
    result: &Value,
) -> McpResult<Option<FinalCacheTtlDiagnostic>> {
    let CoreRequest::Final(request) = request else {
        return Ok(None);
    };
    if !matches!(
        request,
        fastmcp_protocol::FinalCoreRequest::ToolsList(_)
            | fastmcp_protocol::FinalCoreRequest::ResourcesList(_)
            | fastmcp_protocol::FinalCoreRequest::ResourceTemplatesList(_)
            | fastmcp_protocol::FinalCoreRequest::ResourcesRead(_)
            | fastmcp_protocol::FinalCoreRequest::PromptsList(_)
    ) {
        return Ok(None);
    }
    let Some(members) = result.as_object() else {
        return Ok(None);
    };
    if members
        .get("resultType")
        .is_some_and(|result_type| result_type.as_str() != Some("complete"))
    {
        return Ok(None);
    }

    // The protocol classifies mathematical integers, including exponent
    // spellings and signed zero. Only the top-level member is authoritative.
    let invalid = || McpError::invalid_request("Invalid peer cache ttlMs");
    let member = match members.get("ttlMs") {
        None => None,
        Some(Value::Number(ttl)) => Some(ExactJsonValue::Number(ttl.to_string())),
        Some(_) => return Err(invalid()),
    };
    let (ttl, _) = decode_peer_cache_ttl(member.as_ref()).map_err(|_| invalid())?;
    Ok(ttl.deviation())
}

/// Public snapshot of one active correlation record.
///
/// The executor exposes these records so callers can audit exactly which
/// request owns a response slot without access to the concrete transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRequestRecord {
    /// Canonical key for this correlation; numeric wire aliases share one key.
    pub correlation_key: CorrelationKey,
    /// Exact JSON-RPC request ID sent to the peer.
    pub request_id: RequestId,
    /// Monotonic generation for a request ID that may later be tombstoned.
    pub execution_generation: u64,
    /// Whether the request has entered the response-wait phase.
    pub request_state: ExecutionTerminalState,
    /// Whether the request bytes were committed to the transport.
    pub send_committed: bool,
    /// Post-send idle deadline recorded for the execution owner.
    pub idle_deadline: Instant,
    /// Non-resettable post-send absolute deadline recorded for the owner.
    pub absolute_deadline: Instant,
    /// Current terminal state; active entries are always [`Self::request_state`].
    pub terminal_state: ExecutionTerminalState,
    /// Whether a cancellation transition has been selected for this owner.
    pub cancellation_committed: bool,
    /// Generation retained by a later tombstone, if this record has retired.
    pub tombstone_generation: Option<u64>,
}

/// Exactly-once execution state visible to callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionTerminalState {
    /// The execution remains eligible to receive one final response.
    Pending,
    /// A final JSON-RPC response was accepted for the exact owner.
    Response,
    /// The transport or peer protocol failed the owner.
    Failed,
    /// The owner was abandoned and a cancellation request was selected.
    Cancelled,
}

/// The one local cause that won an execution's terminal transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionTerminalReason {
    /// The peer final response won the terminal transition.
    FinalResponse,
    /// The caller explicitly cancelled the execution.
    CallerCancelled,
    /// The request-owned handle was dropped before its final response.
    CallerDropped,
    /// A valid, accepted peer subscription teardown selected cancellation.
    PeerSubscriptionTeardown,
    /// The committed request made no qualifying progress before idle expiry.
    IdleTimeout,
    /// The non-resettable committed request lifetime elapsed.
    AbsoluteTimeout,
    /// The shared connection or peer ingress failed.
    ConnectionLost,
    /// The exact owner received an invalid final MCP result envelope.
    PeerProtocol,
    /// The configured HTTP credential could no longer authorize dispatch.
    CredentialUnavailable,
    /// The request or its current host denied a required runtime capability.
    CapabilityDenied,
    /// Local executor shutdown selected the terminal transition.
    Shutdown,
}

/// Typed, local-only cancellation indication for an execution owner.
///
/// This intentionally exposes a classifier rather than peer-provided text;
/// raw cancellation reasons are never copied into an observer event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancellationRequested {
    /// Exact request ID whose cancellation was selected.
    pub request_id: RequestId,
    /// Local classifier for the selected cancellation source.
    pub reason: ExecutionTerminalReason,
}

/// Cooperative cancellation handle owned by one exact-2024 reverse request.
///
/// The executor cancels this handle only after accepting an ID-free legacy
/// `notifications/cancelled` notification that names this request's live
/// owner. A callback must use its own checkpoints before producing effects.
const REVERSE_CALLBACK_OPEN: u8 = 0;
const REVERSE_CALLBACK_CANCELLED: u8 = 1;
const REVERSE_CALLBACK_RESPONSE_SENT: u8 = 2;

#[derive(Clone, Debug)]
pub struct ReverseRequestCancellation(Arc<AtomicU8>);

impl ReverseRequestCancellation {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU8::new(REVERSE_CALLBACK_OPEN)))
    }

    pub(crate) fn cancel(&self) {
        let _ = self.0.compare_exchange(
            REVERSE_CALLBACK_OPEN,
            REVERSE_CALLBACK_CANCELLED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn is_open(&self) -> bool {
        self.0.load(Ordering::Acquire) == REVERSE_CALLBACK_OPEN
    }

    pub(crate) fn record_response_sent(&self) {
        let previous = self.0.compare_exchange(
            REVERSE_CALLBACK_OPEN,
            REVERSE_CALLBACK_RESPONSE_SENT,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        debug_assert!(
            previous.is_ok(),
            "only an elected open callback can record a response write"
        );
    }

    pub(crate) fn belongs_to_same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Returns whether the server or owning connection cancelled this request.
    #[must_use]
    pub fn is_cancel_requested(&self) -> bool {
        self.0.load(Ordering::Acquire) == REVERSE_CALLBACK_CANCELLED
    }

    /// Returns `RequestCancelled` when this reverse request is no longer live.
    pub fn checkpoint(&self) -> McpResult<()> {
        if self.is_cancel_requested() {
            return Err(McpError::request_cancelled());
        }
        Ok(())
    }
}

/// One exact-2024 server-authored reverse request together with its response
/// capability.
///
/// The capability is local to both this request incarnation and this executor
/// connection. It cannot answer a later request that happens to reuse the
/// same JSON-RPC ID, including after a matching cancellation.
#[derive(Clone, Debug)]
pub struct ReverseRequest {
    request: JsonRpcRequest,
    cancellation: ReverseRequestCancellation,
    owner: Arc<ReverseRequestOwner>,
}

#[derive(Debug)]
struct ReverseRequestOwner {
    cancellation: ReverseRequestCancellation,
}

impl Drop for ReverseRequestOwner {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

impl ReverseRequest {
    /// Returns the exact server-authored request frame.
    #[must_use]
    pub fn request(&self) -> &JsonRpcRequest {
        &self.request
    }

    /// Returns the exact response ID carried by this request.
    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        self.request
            .id
            .as_ref()
            .expect("reverse request owners always retain a request ID")
    }

    /// Returns the cooperative cancellation handle for this request owner.
    #[must_use]
    pub fn cancellation(&self) -> &ReverseRequestCancellation {
        &self.cancellation
    }
}

#[derive(Clone, Debug)]
struct ActiveReverseRequest {
    request_id: RequestId,
    cancellation: ReverseRequestCancellation,
    owner: Weak<ReverseRequestOwner>,
}

/// Immutable receipt for the terminal CAS of one execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionTerminalRecord {
    /// State selected by the single terminal transition.
    pub terminal_state: ExecutionTerminalState,
    /// Cause selected by the single terminal transition.
    pub terminal_reason: ExecutionTerminalReason,
    /// Whether a peer final response, rather than a local error, was delivered.
    pub final_delivered: bool,
    /// Whether this terminal path selected cancellation.
    pub cancellation_committed: bool,
    /// Number of cancellation transport sends attempted for this execution.
    pub cancellation_transport_attempts: u8,
    /// Whether the one typed local cancellation event was published.
    pub local_cancellation_event: bool,
    /// Whether the response waiter was released.
    pub waiter_release: bool,
    /// Whether the canonical request ID is retained to discard a late final response.
    pub tombstone: bool,
}

/// Bounds for an automatic opaque-cursor pagination sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaginationBounds {
    max_pages: usize,
    max_items: usize,
    max_decoded_bytes: usize,
    deadline: Duration,
}

impl PaginationBounds {
    /// Creates bounds within the frozen CLT-01 B admission interval.
    pub fn new(
        max_pages: usize,
        max_items: usize,
        max_decoded_bytes: usize,
        deadline: Duration,
    ) -> McpResult<Self> {
        if !(MIN_AUTOMATIC_PAGINATION_PAGES..=MAX_AUTOMATIC_PAGINATION_PAGES).contains(&max_pages)
            || !(MIN_AUTOMATIC_PAGINATION_ITEMS..=MAX_AUTOMATIC_PAGINATION_ITEMS)
                .contains(&max_items)
            || !(MIN_AUTOMATIC_PAGINATION_DECODED_BYTES..=MAX_AUTOMATIC_PAGINATION_DECODED_BYTES)
                .contains(&max_decoded_bytes)
            || !(MIN_AUTOMATIC_PAGINATION_DEADLINE..=MAX_AUTOMATIC_PAGINATION_DEADLINE)
                .contains(&deadline)
        {
            return Err(McpError::invalid_params(
                "Automatic pagination bounds fall outside the CLT-01 B admission interval",
            ));
        }
        Ok(Self {
            max_pages,
            max_items,
            max_decoded_bytes,
            deadline,
        })
    }
}

impl Default for PaginationBounds {
    fn default() -> Self {
        Self {
            max_pages: MIN_AUTOMATIC_PAGINATION_PAGES,
            max_items: MIN_AUTOMATIC_PAGINATION_ITEMS,
            max_decoded_bytes: MIN_AUTOMATIC_PAGINATION_DECODED_BYTES,
            deadline: MIN_AUTOMATIC_PAGINATION_DEADLINE,
        }
    }
}

/// State machine for opaque pagination cursors.
///
/// A present cursor, including the empty string and a repeated value, always
/// means another page. Only an absent field finishes the sequence.
#[derive(Clone, Debug)]
pub struct OpaquePagination {
    bounds: PaginationBounds,
    started_at: Instant,
    pages: usize,
    items: usize,
    decoded_bytes: usize,
    next_cursor: Option<String>,
    complete: bool,
}

impl OpaquePagination {
    /// Starts a bounded pagination sequence at `started_at`.
    #[must_use]
    pub fn new(bounds: PaginationBounds, started_at: Instant) -> Self {
        Self {
            bounds,
            started_at,
            pages: 0,
            items: 0,
            decoded_bytes: 0,
            next_cursor: None,
            complete: false,
        }
    }

    /// Admits one decoded page and records its next cursor verbatim.
    ///
    /// Returns `true` when the next cursor field is present, independently of
    /// its contents; callers must issue another request in that case.
    pub fn accept_page(
        &mut self,
        next_cursor: Option<String>,
        item_count: usize,
        decoded_bytes: usize,
        observed_at: Instant,
    ) -> McpResult<bool> {
        if self.complete {
            return Err(McpError::invalid_request(
                "Automatic pagination received a page after cursor absence completed it",
            ));
        }
        if observed_at.duration_since(self.started_at) > self.bounds.deadline {
            return Err(McpError::internal_error(
                "Automatic pagination deadline elapsed",
            ));
        }
        self.pages = self.pages.checked_add(1).ok_or_else(|| {
            McpError::internal_error("Automatic pagination page counter overflowed")
        })?;
        self.items = self.items.checked_add(item_count).ok_or_else(|| {
            McpError::internal_error("Automatic pagination item counter overflowed")
        })?;
        self.decoded_bytes = self
            .decoded_bytes
            .checked_add(decoded_bytes)
            .ok_or_else(|| {
                McpError::internal_error("Automatic pagination byte counter overflowed")
            })?;
        if self.pages > self.bounds.max_pages
            || self.items > self.bounds.max_items
            || self.decoded_bytes > self.bounds.max_decoded_bytes
        {
            return Err(McpError::internal_error(
                "Automatic pagination exceeded a local bound",
            ));
        }
        self.complete = next_cursor.is_none();
        self.next_cursor = next_cursor;
        Ok(!self.complete)
    }

    /// Returns the opaque next cursor without normalization or interpretation.
    #[must_use]
    pub fn next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

/// Poll accounting for one synchronous executor operation. Nested maintenance
/// and every iteration of a wait share this ledger. The runtime's `Cx` remains
/// the authority for runtime cancellation, masks, deadlines and transport
/// access. This separate operation-admission limit also applies inside a
/// runtime cancellation mask; consuming it never cancels a shared `Cx`.
struct ExecutionTurn<'cx> {
    cx: &'cx Cx,
    budget: Cell<asupersync::Budget>,
}

impl<'cx> ExecutionTurn<'cx> {
    fn new(cx: &'cx Cx) -> Self {
        Self {
            cx,
            budget: Cell::new(cx.budget()),
        }
    }

    fn checkpoint(&self) -> McpResult<()> {
        self.cx
            .checkpoint()
            .map_err(|_| McpError::request_cancelled())?;
        let mut budget = self.budget.get();
        if budget.poll_quota != u32::MAX {
            budget
                .consume_poll()
                .ok_or_else(McpError::request_cancelled)?;
            self.budget.set(budget);
        }
        Ok(())
    }
}

impl std::ops::Deref for ExecutionTurn<'_> {
    type Target = Cx;

    fn deref(&self) -> &Self::Target {
        self.cx
    }
}

// Install method-specific routing state while the send still owns the
// executor lock. A cloned reader can observe a reply as soon as it unlocks.
enum ExecutionRegistration {
    Extension(ClientExtensionResultAdmission),
    #[cfg(feature = "tasks")]
    TaskSubscription(SubscriptionFilter),
}

// Both listeners use subscriptions/listen. Keep the decoder selected at
// registration even after the request's filter and queue have been released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubscriptionKind {
    Core,
    #[cfg(feature = "tasks")]
    Tasks,
}

#[derive(Debug)]
struct PendingExecution {
    record: PendingRequestRecord,
    /// A staged native request reserves its ID and progress token immediately.
    /// Only a complete line can own peer traffic. The later successful flush
    /// sets `record.send_committed` and arms the response clocks.
    frame_written: bool,
    /// The execution's originating lifetime, not whichever sibling or
    /// connection driver happens to service the shared transport next.
    /// Retain the real context so its clock, masks and cancellation state
    /// cannot be replaced by a later observer's more permissive context.
    caller: Cx,
    request_cancellation: Option<McpRequestCancellation>,
    owner_dropped: OwnerDropped,
    timeout_policy: ExecutionTimeoutPolicy,
    /// Canonical identity of the optional marker advertised in `_meta`.
    ///
    /// Progress is never correlated from a JSON-RPC request ID alone: a peer
    /// notification belongs to this request only when its token has the same
    /// string identity or exact mathematical integer value.
    advertised_progress_key: Option<CorrelationKey>,
    last_progress: Option<ExactNonNegativeJsonNumber>,
    method: String,
    subscription: Option<SubscriptionKind>,
    extension_result: Option<ClientExtensionResultAdmission>,
}

impl PendingExecution {
    // Only the originating context supplies the clock and cancellation mask.
    fn caller_stopped(&self) -> bool {
        if self.caller.checkpoint().is_err() {
            return true;
        }
        let Some(cancellation) = &self.request_cancellation else {
            return false;
        };
        cancellation.is_cancel_requested()
            || self
                .caller
                .budget()
                .deadline
                .is_some_and(|deadline| self.caller.now() >= deadline)
    }
}

#[derive(Clone, Copy, Debug)]
enum ExecutionTimeoutPolicy {
    Request(RequestTimeoutPolicy),
    Subscription {
        policy: SubscriptionTimeoutPolicy,
        retained_absolute_deadline: Option<Instant>,
    },
}

impl ExecutionTimeoutPolicy {
    fn idle_timeout(self) -> Duration {
        match self {
            Self::Request(policy) => policy.idle_timeout(),
            Self::Subscription { policy, .. } => policy.idle_timeout(),
        }
    }

    fn absolute_timeout(self) -> Duration {
        match self {
            Self::Request(policy) => policy.absolute_timeout(),
            Self::Subscription { policy, .. } => policy.absolute_timeout(),
        }
    }

    fn retained_absolute_deadline(self) -> Option<Instant> {
        match self {
            Self::Subscription {
                retained_absolute_deadline,
                ..
            } => retained_absolute_deadline,
            Self::Request(_) => None,
        }
    }

    fn check_retained_lifetime(self) -> McpResult<()> {
        if self
            .retained_absolute_deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(request_timeout_error(RequestTimeoutSource::Absolute));
        }
        Ok(())
    }

    fn resets_idle_on_matching_progress(self) -> bool {
        matches!(self, Self::Request(policy) if policy.resets_idle_on_matching_progress())
    }
}

/// The first committed listener's non-renewable lifetime. A replacement
/// process cannot replace this caller's clock/cancellation or restart its
/// absolute timer while re-establishing a subscription.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub(crate) struct SubscriptionLifetime {
    pub(crate) caller: Cx,
    pub(crate) request_cancellation: Option<McpRequestCancellation>,
    pub(crate) absolute_deadline: Instant,
}

#[cfg(unix)]
impl SubscriptionLifetime {
    pub(crate) fn is_stopped(&self) -> bool {
        self.caller.checkpoint().is_err()
            || self
                .caller
                .budget()
                .deadline
                .is_some_and(|deadline| self.caller.now() >= deadline)
            || self
                .request_cancellation
                .as_ref()
                .is_some_and(McpRequestCancellation::is_cancel_requested)
            || Instant::now() >= self.absolute_deadline
    }
}

/// Returns the exact progress marker a client request advertised, when valid.
///
/// A generic raw request may omit `_meta` or supply an invalid marker. Neither
/// case grants a peer progress notification ownership of that execution.
fn advertised_progress_marker(params: Option<&Value>) -> Option<ProgressMarker> {
    let marker = params
        .and_then(Value::as_object)
        .and_then(|params| params.get("_meta"))
        .and_then(Value::as_object)
        .and_then(|meta| meta.get("progressToken"))?;
    serde_json::from_value(marker.clone()).ok()
}

/// Returns one valid typed marker from a peer progress notification.
fn progress_notification_marker(notification: &JsonRpcRequest) -> Option<ProgressMarker> {
    let marker = notification
        .params
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|params| params.get("progressToken"))?;
    serde_json::from_value(marker.clone()).ok()
}

/// Progress tokens use the same exact integer/string identity as request IDs.
/// Keep their wire spelling in the request while using one mathematical key
/// for ownership, including integral decimal/exponent and signed-zero aliases.
pub(super) fn progress_marker_key(marker: &ProgressMarker) -> Option<CorrelationKey> {
    match marker {
        ProgressMarker::String(marker) => Some(CorrelationKey::String(marker.clone())),
        ProgressMarker::Number(marker) => RequestId::Integer(marker.as_str().to_owned())
            .correlation_key()
            .ok(),
    }
}

/// Shared dropped-owner marker. This replaces the executor's local
/// `Rc<Cell<bool>>` ownership so cloned execution handles can cross the
/// negotiated stdio boundary without relying on thread-local state.
#[derive(Clone, Debug)]
struct OwnerDropped(Arc<AtomicBool>);

impl OwnerDropped {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn set(&self, value: bool) {
        self.0.store(value, Ordering::Release);
    }
}

/// Mutex-backed executor state ownership.
///
/// The transport-neutral adapter retains its historical synchronous API. The
/// negotiated stdio client uses its own sole ingress arbiter and shared
/// response registry; this wrapper removes the old `Rc<RefCell<_>>` ownership
/// from public request handles.
struct SharedExecutorState<T> {
    inner: Arc<Mutex<ExecutorState<T>>>,
    // A stdio writer can hold the state lock for the entire native commit.
    // Let the owning client check the first failure without waiting behind it.
    terminal_error: Arc<OnceLock<McpError>>,
}

impl<T> std::fmt::Debug for SharedExecutorState<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A single request handle must not print its siblings' results,
        // uncorrelated replies, or the connection's transport.
        f.debug_struct("SharedExecutorState")
            .finish_non_exhaustive()
    }
}

impl<T> Clone for SharedExecutorState<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            terminal_error: Arc::clone(&self.terminal_error),
        }
    }
}

impl<T> SharedExecutorState<T> {
    fn new(state: ExecutorState<T>) -> Self {
        Self {
            terminal_error: Arc::clone(&state.terminal_error),
            inner: Arc::new(Mutex::new(state)),
        }
    }

    fn borrow(&self) -> MutexGuard<'_, ExecutorState<T>> {
        self.inner
            .lock()
            .expect("request executor state mutex poisoned")
    }

    fn borrow_mut(&self) -> MutexGuard<'_, ExecutorState<T>> {
        self.borrow()
    }

    fn try_borrow_mut(&self) -> Result<MutexGuard<'_, ExecutorState<T>>, ()> {
        self.inner.try_lock().map_err(|_| ())
    }

    fn ptr_eq(left: &Self, right: &Self) -> bool {
        Arc::ptr_eq(&left.inner, &right.inner)
    }
}

#[cfg(feature = "tasks")]
#[derive(Clone, Debug)]
enum TaskExecutionOperation {
    ToolCall,
    Get(TaskId),
    Update,
    Cancel,
    Subscription,
}

#[cfg(feature = "tasks")]
#[derive(Debug)]
struct TaskSubscription {
    requested_filter: SubscriptionFilter,
    accepted_filter: Option<SubscriptionFilter>,
    acknowledgement_delivered: bool,
    notifications: VecDeque<RetainedTaskNotification>,
    retained_bytes: usize,
}

#[cfg(feature = "tasks")]
#[derive(Debug)]
struct RetainedTaskNotification {
    notification: TaskStatusNotification,
    reservation: TaskNotificationReservation,
}

/// Capacity follows each event until ownership is transferred to its caller or
/// the listener is retired. Dropping a terminal, abandoned, or failed listener
/// releases its events without relying on every map-removal path to account.
#[cfg(feature = "tasks")]
#[derive(Debug)]
struct TaskNotificationReservation {
    total: Arc<AtomicUsize>,
    bytes: usize,
}

#[cfg(feature = "tasks")]
impl TaskNotificationReservation {
    fn reserve(total: &Arc<AtomicUsize>, bytes: usize) -> Option<Self> {
        total
            .try_update(Ordering::AcqRel, Ordering::Acquire, |retained| {
                retained
                    .checked_add(bytes)
                    .filter(|next| *next <= MAX_TASK_SUBSCRIPTION_TOTAL_BYTES)
            })
            .ok()?;
        Some(Self {
            total: Arc::clone(total),
            bytes,
        })
    }
}

#[cfg(feature = "tasks")]
impl Drop for TaskNotificationReservation {
    fn drop(&mut self) {
        let previous = self.total.fetch_sub(self.bytes, Ordering::AcqRel);
        debug_assert!(previous >= self.bytes);
    }
}

#[cfg(feature = "tasks")]
impl TaskSubscription {
    fn validate_acknowledgement(
        &self,
        request_id: &RequestId,
        params: &Value,
    ) -> McpResult<SubscriptionFilter> {
        if self.accepted_filter.is_some() {
            return Err(McpError::invalid_request(
                "Tasks subscription received a duplicate acknowledgement",
            ));
        }
        let acknowledgement: FinalSubscriptionsAcknowledgedNotificationParams =
            serde_json::from_value(params.clone()).map_err(|_| {
                McpError::invalid_request("Tasks subscription acknowledgement is invalid")
            })?;
        crate::validate_subscription_acknowledgement(
            request_id,
            &self.requested_filter,
            &acknowledgement,
        )?;
        Ok(acknowledgement.notifications)
    }

    fn admits_notification(&self, bytes: usize) -> bool {
        self.notifications.len() < MAX_TASK_SUBSCRIPTION_QUEUED_EVENTS
            && self
                .retained_bytes
                .checked_add(bytes)
                .is_some_and(|next| next <= MAX_TASK_SUBSCRIPTION_QUEUED_BYTES)
    }

    fn pop_event(&mut self) -> Option<StdioTaskSubscriptionEvent> {
        if !self.acknowledgement_delivered {
            let filter = self.accepted_filter.clone()?;
            self.acknowledgement_delivered = true;
            return Some(StdioTaskSubscriptionEvent::Acknowledged(filter));
        }
        let event = self.notifications.pop_front()?;
        self.retained_bytes -= event.reservation.bytes;
        Some(StdioTaskSubscriptionEvent::Notification(event.notification))
    }

    fn take_notifications(&mut self) -> Vec<TaskStatusNotification> {
        self.retained_bytes = 0;
        self.notifications
            .drain(..)
            .map(|retained| retained.notification)
            .collect()
    }
}

/// Check the admitted wire size before constructing another typed Task result.
/// Typed-only adapters use a bounded counting sink instead of an encoded copy.
#[cfg(feature = "tasks")]
fn task_subscription_notification_bytes(
    notification: &JsonRpcRequest,
    source: Option<&[u8]>,
) -> McpResult<usize> {
    if let Some(source) = source {
        return (source.len() <= MAX_TASK_SUBSCRIPTION_EVENT_BYTES)
            .then_some(source.len())
            .ok_or_else(|| {
                McpError::invalid_request("Tasks subscription event byte bound exceeded")
            });
    }

    struct Counter(usize);

    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let next = self
                .0
                .checked_add(bytes.len())
                .filter(|next| *next <= MAX_TASK_SUBSCRIPTION_EVENT_BYTES)
                .ok_or_else(|| {
                    std::io::Error::other("Tasks subscription event byte bound exceeded")
                })?;
            self.0 = next;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, notification)
        .map_err(|_| McpError::invalid_request("Tasks subscription event byte bound exceeded"))?;
    Ok(counter.0)
}

type ExecutionOutcome = McpResult<Box<DecodedFinalResponse>>;

// Remove the whole generation in one turn. A generic response consumer
// discards unrequested events, while a Tasks waiter receives them with the
// same terminal even if another driver closes the connection.
struct TakenTerminal {
    outcome: ExecutionOutcome,
    stream: Vec<JsonRpcRequest>,
    #[cfg(feature = "tasks")]
    subscription: Option<TaskSubscription>,
}

#[cfg(feature = "tasks")]
impl TakenTerminal {
    fn into_task_subscription(
        self,
        request: &CoreRequest,
    ) -> McpResult<(SubscriptionFilter, VecDeque<RetainedTaskNotification>)> {
        let response = self.outcome?.into_task_success()?;
        let subscription = self
            .subscription
            .ok_or_else(|| McpError::invalid_request("Tasks subscription state is unavailable"))?;
        let decoded = match response.raw_result.as_deref() {
            Some(source) => request.decode_response_result(&response.response, source),
            None => request.decode_response(&response.response),
        };
        if !matches!(
            decoded,
            Ok(CoreResult::Final(FinalCoreResult::SubscriptionsListen { .. }))
        ) {
            return Err(McpError::invalid_request(
                "Tasks subscription terminal result is not a matching subscriptions/listen completion",
            ));
        }
        let accepted = subscription.accepted_filter.ok_or_else(|| {
            McpError::invalid_request("Tasks subscription terminated before acknowledgement")
        })?;
        Ok((accepted, subscription.notifications))
    }
}

// A handle can lose the try-lock in Drop after its request leaves pending.
// Keep its generation's signal until the outcome is consumed or released.
#[derive(Debug)]
struct TerminalRetention {
    expires_at: Instant,
    owner_dropped: OwnerDropped,
}

/// One admitted JSON-RPC final response and its lossless result envelope.
///
/// JSON-RPC error responses have no result envelope, so their `decoded` field
/// is absent and the caller receives the peer's typed JSON-RPC error instead.
#[derive(Debug)]
struct DecodedFinalResponse {
    response: JsonRpcResponse,
    raw_result: Option<String>,
    // Delivery to the waiter can be delayed by progress or a pending flush.
    received_at: Instant,
    decoded: Option<AdmittedFinalResult>,
}

// The public routing API accepts two independent inputs. Only the transport
// can supply a token already bound to an immutable, admitted response.
enum ResultSource {
    Frame(String),
    Supplied(String),
}

impl ResultSource {
    fn checked(self, response: &JsonRpcResponse) -> McpResult<String> {
        let Some(result) = response.result.as_ref() else {
            return Err(McpError::invalid_request(
                "Peer final result source does not match the response kind",
            ));
        };
        match self {
            Self::Frame(source) => Ok(source),
            Self::Supplied(source) => {
                let invalid =
                    || McpError::invalid_request("Peer final result source is not valid JSON");
                // Check decoded names before a Value can discard duplicates
                // or turn a private serde marker into a scalar.
                admit_raw_json_for_value(
                    source.as_bytes(),
                    source.len(),
                    RawJsonTopLevel::AnyValue,
                )
                .map_err(|_| invalid())?;
                let admitted: Value = serde_json::from_str(&source).map_err(|_| invalid())?;
                if result != &admitted {
                    return Err(McpError::invalid_request(
                        "Peer final result source differs from its typed response",
                    ));
                }
                Ok(source)
            }
        }
    }
}

#[derive(Debug)]
enum AdmittedFinalResult {
    Core(Box<DecodedResult>, Option<ResultPeerDiagnostic>),
    Task,
    /// An exact registered discriminator admitted for this request owner.
    /// Its source is available only through the extension/raw result surface.
    Extension,
    /// `subscriptions/listen` completion is method-shaped, not a generic
    /// complete-result payload. Keep the admitted source for the typed
    /// listener instead of forcing it through [`CoreResultDiscriminatorPolicy`].
    SubscriptionListen,
}

impl DecodedFinalResponse {
    fn admit(
        response: JsonRpcResponse,
        raw_result: Option<ResultSource>,
        received_at: Instant,
        peer_era: ResultPeerEra,
        accepts_task_result: bool,
        retain_subscription_listen: bool,
        extension_result: Option<&ClientExtensionResultAdmission>,
    ) -> McpResult<Self> {
        let raw_result = raw_result
            .map(|source| source.checked(&response))
            .transpose()?;
        let decoded = response
            .result
            .as_ref()
            .map(|result| {
                if let Some(admission) = extension_result {
                    let source = raw_result.as_deref().ok_or_else(|| {
                        McpError::invalid_request(
                            "Peer final extension response lost its admitted result source",
                        )
                    })?;
                    let (decoded, diagnostic) = admission.decode_result(source)?;
                    return Ok(match decoded {
                        DecodedResult::Deferred(_) => AdmittedFinalResult::Extension,
                        decoded => AdmittedFinalResult::Core(Box::new(decoded), diagnostic),
                    });
                }
                if retain_subscription_listen {
                    return Ok(AdmittedFinalResult::SubscriptionListen);
                }
                if accepts_task_result
                    && result.get("resultType").and_then(Value::as_str) == Some("task")
                {
                    return Ok(AdmittedFinalResult::Task);
                }
                let encoded = match raw_result.as_deref() {
                    Some(source) => Cow::Borrowed(source),
                    None => Cow::Owned(serde_json::to_string(result).map_err(|_| {
                        McpError::invalid_request(
                            "Peer final result could not be encoded for protocol admission",
                        )
                    })?),
                };
                decode_peer_result(&encoded, peer_era, &CoreResultDiscriminatorPolicy)
                    .map_err(|_| {
                        McpError::invalid_request("Peer final result failed protocol decoding")
                    })
                    .map(|(result, diagnostic)| {
                        AdmittedFinalResult::Core(Box::new(result), diagnostic)
                    })
            })
            .transpose()?;
        Ok(Self {
            response,
            raw_result,
            received_at,
            decoded,
        })
    }

    // A JSON-RPC refusal is a complete reply. Check it before requiring a
    // success discriminator, a result source, or a listener acknowledgement.
    #[cfg(feature = "tasks")]
    fn into_task_success(self) -> McpResult<Self> {
        if let Some(error) = self.response.error {
            return Err(crate::json_rpc_error_to_mcp(error));
        }
        Ok(self)
    }

    #[cfg(feature = "tasks")]
    fn decode_task_result<R: serde::de::DeserializeOwned>(self, method: &str) -> McpResult<R> {
        let reply = self.into_task_success()?;
        let result = reply.response.result.ok_or_else(|| {
            McpError::invalid_request(format!("Peer {method} response did not contain a result"))
        })?;
        // A completed tasks/get embeds a tool result whose exact JSON must
        // survive. Fall back to Value for transports without a source frame.
        match reply.raw_result {
            Some(source) => serde_json::from_str(&source),
            None => serde_json::from_value(result),
        }
        .map_err(|_| McpError::invalid_request(format!("Peer {method} result is invalid")))
    }

    fn into_decoded(self) -> McpResult<(DecodedResult, Option<ResultPeerDiagnostic>)> {
        match self.decoded {
            Some(AdmittedFinalResult::Core(decoded, diagnostic)) => Ok((*decoded, diagnostic)),
            Some(AdmittedFinalResult::Task) => Err(McpError::invalid_request(
                "Tasks result requires its typed Tasks execution surface",
            )),
            Some(AdmittedFinalResult::Extension) => Err(McpError::invalid_request(
                "Extension result requires its admitted extension execution surface",
            )),
            Some(AdmittedFinalResult::SubscriptionListen) => Err(McpError::invalid_request(
                "Listen result requires its typed subscription surface",
            )),
            None => {
                let error = self
                    .response
                    .error
                    .expect("validated JSON-RPC final responses have either result or error");
                Err(crate::json_rpc_error_to_mcp(error))
            }
        }
    }
}

#[derive(Debug)]
struct Tombstone {
    generation: u64,
    expires_at: Instant,
    /// Retired subscription traffic remains owned by this bounded correlation
    /// record; it cannot become an event of a replacement listener.
    subscription: Option<SubscriptionKind>,
    /// Peer-produced terminal outcomes remain observable as duplicate
    /// diagnostics; abandoned-owner finals are silently discarded instead.
    retain_late_response_diagnostic: bool,
}

#[derive(Debug)]
struct PendingCancellationControl {
    request_id: RequestId,
    generation: u64,
    message: JsonRpcMessage,
}

// The transport must attest that publication never began and the writer is
// reusable. Checking a stopped context alone cannot rule out a partial write.
fn retryable_send_refusal(cx: &Cx, error: &TransportSendError) -> bool {
    match error {
        TransportSendError::BackpressureBeforeCommit(cause) => {
            cause.kind() == std::io::ErrorKind::WouldBlock
        }
        TransportSendError::CancelledBeforeCommit => cx.checkpoint().is_err(),
        TransportSendError::Uncertain(_) => false,
    }
}

fn send_failure_cause(error: TransportSendError) -> TransportError {
    match error {
        TransportSendError::BackpressureBeforeCommit(error) => TransportError::Io(error),
        TransportSendError::CancelledBeforeCommit => TransportError::Cancelled,
        TransportSendError::Uncertain(error) => error,
    }
}

/// Charge the serialized envelope, including IDs and error data, without
/// allocating an encoded copy. Keep the charge with each event for FIFO reads.
#[derive(Debug)]
struct PeerQueue<T> {
    messages: VecDeque<(T, usize)>,
    bytes: usize,
}

impl<T: serde::Serialize> PeerQueue<T> {
    const fn new() -> Self {
        Self {
            messages: VecDeque::new(),
            bytes: 0,
        }
    }

    fn push(&mut self, message: T, available: usize) -> Option<usize> {
        if self.messages.len() >= MAX_RETAINED_PEER_ACTIVITY {
            return None;
        }
        let remaining = (MAX_PEER_QUEUE_BYTES - self.bytes).min(available);
        let bytes = crate::measure_serialized_bytes(&message, remaining).ok()?;
        self.messages.push_back((message, bytes));
        self.bytes += bytes;
        Some(bytes)
    }

    fn drain(&mut self) -> impl Iterator<Item = T> {
        self.bytes = 0;
        self.messages.drain(..).map(|(message, _)| message)
    }

    fn take(&mut self) -> Vec<T> {
        self.drain().collect()
    }
}

/// Only the wire envelope counts against the connection queue's byte budget.
/// The observation window is local bookkeeping, never a correlation claim.
#[derive(Debug, serde::Serialize)]
#[serde(transparent)]
struct ConnectionNotification {
    request: JsonRpcRequest,
    #[serde(skip)]
    observed_during: Option<u64>,
}

impl ConnectionNotification {
    fn matches(&self, generation: u64, method: Option<&str>) -> bool {
        self.observed_during == Some(generation)
            && method.is_none_or(|method| self.request.method == method)
    }
}

/// Progress and extension events share the same owner and removal paths.
/// Keep the aggregate charge here so every retirement releases it exactly once.
#[derive(Debug, Default)]
struct RequestStreams {
    queues: HashMap<(RequestId, u64), PeerQueue<JsonRpcRequest>>,
    bytes: usize,
}

impl RequestStreams {
    fn push(&mut self, key: (RequestId, u64), message: JsonRpcRequest) -> McpResult<()> {
        let available = MAX_REQUEST_STREAM_BYTES - self.bytes;
        let full = || McpError::internal_error("Client request stream queue is full");
        let bytes = if let Some(queue) = self.queues.get_mut(&key) {
            queue.push(message, available).ok_or_else(full)?
        } else {
            let mut queue = PeerQueue::new();
            let bytes = queue.push(message, available).ok_or_else(full)?;
            self.queues.insert(key, queue);
            bytes
        };
        self.bytes += bytes;
        Ok(())
    }

    fn pop_front(&mut self, key: &(RequestId, u64)) -> Option<JsonRpcRequest> {
        let queue = self.queues.get_mut(key)?;
        let (event, bytes) = queue.messages.pop_front()?;
        queue.bytes -= bytes;
        self.bytes -= bytes;
        if queue.messages.is_empty() {
            debug_assert_eq!(queue.bytes, 0);
            self.queues.remove(key);
        }
        Some(event)
    }

    fn remove(&mut self, key: &(RequestId, u64)) -> Option<PeerQueue<JsonRpcRequest>> {
        let queue = self.queues.remove(key)?;
        self.bytes -= queue.bytes;
        Some(queue)
    }

    fn take(&mut self, key: &(RequestId, u64)) -> Vec<JsonRpcRequest> {
        self.remove(key)
            .map_or_else(Vec::new, |mut queue| queue.take())
    }
}

#[derive(Debug)]
struct ExecutorState<T> {
    transport: T,
    operator_generation: Option<u64>,
    // An asynchronous connection owner commits writes itself. Its codec
    // lets us reject impossible replies before waiting for a write slot.
    external_codec: Option<fastmcp_transport::Codec>,
    receive_frame: Option<fn(&mut T, &Cx) -> Result<ReceivedTransportFrame, TransportError>>,
    ingress_owner: IngressOwner,
    // One unfinished native document may span several writes. Its first
    // ineligible generation restricts only ingress, never owner liveness.
    next_frame_before: Option<u64>,
    // Frames already queued at a Memory request's publication. Only the
    // observer of identifier-free traffic needs this FIFO boundary.
    queued_before_request: usize,
    pending: HashMap<CorrelationKey, PendingExecution>,
    // A blocking stdio call receives its own progress through Client. It
    // shares token admission with executor clones, but no executor waiter.
    sequential_progress: Weak<CorrelationKey>,
    completed: HashMap<(RequestId, u64), ExecutionOutcome>,
    tombstones: HashMap<CorrelationKey, Tombstone>,
    notifications: PeerQueue<ConnectionNotification>,
    reverse_requests: VecDeque<ReverseRequest>,
    pending_reverse_requests: HashMap<CorrelationKey, ActiveReverseRequest>,
    stream_notifications: RequestStreams,
    uncorrelated_responses: PeerQueue<JsonRpcResponse>,
    terminal_records: HashMap<(RequestId, u64), ExecutionTerminalRecord>,
    terminal_retention: HashMap<(RequestId, u64), TerminalRetention>,
    cancellation_events: VecDeque<CancellationRequested>,
    deferred_cancellations: VecDeque<PendingCancellationControl>,
    // Opposite-direction request IDs do not own a client execution. Keep
    // their external-driver responses separate from cancellation receipts.
    deferred_rejections: VecDeque<Arc<JsonRpcMessage>>,
    #[cfg(feature = "tasks")]
    task_subscriptions: HashMap<(RequestId, u64), TaskSubscription>,
    #[cfg(feature = "tasks")]
    task_subscription_bytes: Arc<AtomicUsize>,
    next_generation: u64,
    result_peer_era: ResultPeerEra,
    terminal_error: Arc<OnceLock<McpError>>,
    /// Opt-in subprocess supervision publishes loss before send-side fanout.
    /// Only the owning Client can combine this local provenance with OS exit
    /// evidence; ordinary/custom/WebSocket executors leave both fields empty.
    #[cfg(unix)]
    stdio_supervision_generation: Option<u64>,
    #[cfg(unix)]
    stdio_send_disconnect: Option<crate::stdio_restart::StdioSendDisconnect>,
    /// An elected real failure remains observable after successful cleanup;
    /// deliberate owner teardown carries a separate fixed observation class.
    terminal_disposition: Option<ExecutorTerminalDisposition>,
    shutdown: bool,
    /// Cleanup has its own outcome: a prior connection failure does not mean
    /// transport closure failed, and a failed closure never becomes success.
    shutdown_error: Option<McpError>,
}

/// The one authority allowed to take the next inbound transport frame.
///
/// An executor starts unclaimed. Its ordinary [`RequestExecutor::drive`]
/// claims self-reader mode, while [`RequestExecutor::drive_frame`] claims the
/// externally driven mode used by a connection-owned selected-I/O arbiter.
/// The modes never switch for a live executor, preventing a response frame
/// from being consumed by a second reader after a request owner has chosen
/// its ingress path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IngressOwner {
    Unclaimed,
    SelfReader,
    ExternalDriver,
}

// Preserve the distinction through the post-read deadline check. A typed
// transport cannot supply evidence of the original peer token.
enum InboundMessage {
    Typed(JsonRpcMessage),
    Frame(ReceivedTransportFrame),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutorTerminalDisposition {
    Failed,
    OwnerStopped,
}

impl<T> ExecutorState<T> {
    fn has_external_writer(&self) -> bool {
        self.external_codec.is_some()
    }

    fn is_routable(&self, pending: &PendingExecution) -> bool {
        pending.frame_written
            && self
                .next_frame_before
                .is_none_or(|limit| pending.record.execution_generation < limit)
    }

    fn routable_requests(&self) -> impl Iterator<Item = &PendingExecution> {
        self.pending
            .values()
            .filter(move |pending| self.is_routable(pending))
    }

    fn routable_request(&self, key: &CorrelationKey) -> Option<&PendingExecution> {
        self.pending
            .get(key)
            .filter(|pending| self.is_routable(pending))
    }

    // The server cancellation codec has already checked any subscriptionId
    // metadata against requestId. Only a published listener can be torn down.
    fn owns_subscription_teardown(&self, request_id: &RequestId) -> bool {
        request_id.correlation_key().is_ok_and(|key| {
            self.routable_request(&key)
                .is_some_and(|pending| pending.subscription.is_some())
        })
    }

    fn progress_owner(&self, key: &CorrelationKey) -> Option<&PendingExecution> {
        let mut owners = self
            .routable_requests()
            .filter(|pending| pending.advertised_progress_key.as_ref() == Some(key));
        let owner = owners.next()?;
        owners.next().is_none().then_some(owner)
    }

    fn check_progress_available(&self, key: &CorrelationKey) -> McpResult<()> {
        if self.sequential_progress.upgrade().as_deref() == Some(key)
            || self
                .pending
                .values()
                .any(|pending| pending.advertised_progress_key.as_ref() == Some(key))
        {
            return Err(McpError::invalid_request(
                "Duplicate in-flight progress token",
            ));
        }
        Ok(())
    }

    fn admission_capacity(
        &self,
        max_in_flight: usize,
        max_correlations: usize,
    ) -> OperatorExecutorCapacity {
        OperatorExecutorCapacity {
            requests: OperatorRequestCapacity {
                limit: max_in_flight,
                pending: self.pending.len(),
                deferred_controls: self.deferred_control_count(),
            },
            correlations: OperatorCorrelationCapacity {
                limit: max_correlations,
                pending: self.pending.len(),
                tombstones: self.tombstones.len(),
                retained_terminals: self.completed.len().max(self.terminal_records.len()),
            },
        }
    }

    fn finish_external_frame(&mut self) {
        self.next_frame_before = None;
        self.queued_before_request = self.queued_before_request.saturating_sub(1);
    }

    // A native proxy serializes requests but can keep independent listeners
    // open. Freeze eligibility at ingress, before a later send or completion
    // can change which request appears to be active.
    fn notification_window(&self) -> Option<u64> {
        if !self.has_external_writer() || self.queued_before_request != 0 {
            return None;
        }
        let mut requests = self
            .routable_requests()
            .filter(|p| matches!(p.timeout_policy, ExecutionTimeoutPolicy::Request(_)));
        let generation = requests.next()?.record.execution_generation;
        requests.next().is_none().then_some(generation)
    }

    fn retain_notification(&mut self, request: JsonRpcRequest) -> bool {
        let event = ConnectionNotification {
            request,
            observed_during: self.notification_window(),
        };
        self.notifications
            .push(event, MAX_PEER_QUEUE_BYTES)
            .is_some()
    }

    fn retain_uncorrelated_response(&mut self, response: JsonRpcResponse) -> bool {
        self.uncorrelated_responses
            .push(response, MAX_PEER_QUEUE_BYTES)
            .is_some()
    }

    fn retain_reverse_request(&mut self, request: JsonRpcRequest) -> McpResult<()> {
        self.prune_abandoned_reverse_requests();
        let request_id = request.id.clone().ok_or_else(|| {
            McpError::invalid_request("Client reverse request omitted a JSON-RPC request ID")
        })?;
        let key = request_id.correlation_key().map_err(|_| {
            McpError::invalid_request("Client reverse request has an invalid JSON-RPC request ID")
        })?;
        if self.pending_reverse_requests.contains_key(&key) {
            return Err(McpError::invalid_request(
                "Client reverse request ID is already active",
            ));
        }
        if self.pending_reverse_requests.len() >= MAX_RETAINED_PEER_ACTIVITY {
            return Err(McpError::internal_error(
                "Client reverse-request capacity is full",
            ));
        }
        let cancellation = ReverseRequestCancellation::new();
        let owner = Arc::new(ReverseRequestOwner {
            cancellation: cancellation.clone(),
        });
        self.pending_reverse_requests.insert(
            key,
            ActiveReverseRequest {
                request_id: request_id.clone(),
                cancellation: cancellation.clone(),
                owner: Arc::downgrade(&owner),
            },
        );
        self.reverse_requests.push_back(ReverseRequest {
            request,
            cancellation,
            owner,
        });
        Ok(())
    }

    fn prune_abandoned_reverse_requests(&mut self) {
        self.pending_reverse_requests
            .retain(|_, request| request.owner.strong_count() > 0);
    }

    fn defer_cancellation(&mut self, cancellation: PendingCancellationControl) -> McpResult<()> {
        if self.deferred_control_count() >= DEFAULT_MAX_IN_FLIGHT_EXECUTIONS {
            let error = McpError::internal_error("Client cancellation control queue is full");
            self.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
            return Err(error);
        }
        self.deferred_cancellations.push_back(cancellation);
        Ok(())
    }

    fn deferred_control_count(&self) -> usize {
        self.deferred_cancellations
            .len()
            .saturating_add(self.deferred_rejections.len())
    }

    fn defer_rejection(&mut self, rejection: JsonRpcMessage) -> McpResult<()> {
        if self.deferred_control_count() >= DEFAULT_MAX_IN_FLIGHT_EXECUTIONS {
            let error = McpError::internal_error("Client rejection control queue is full");
            self.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
            return Err(error);
        }
        self.deferred_rejections.push_back(Arc::new(rejection));
        Ok(())
    }

    fn prune_tombstones(&mut self, now: Instant) {
        self.tombstones
            .retain(|_, tombstone| tombstone.expires_at > now);
    }

    fn retired_subscription(&self, key: &CorrelationKey) -> Option<SubscriptionKind> {
        self.tombstones
            .get(key)
            .filter(|receipt| receipt.expires_at > Instant::now())
            .and_then(|receipt| receipt.subscription)
    }

    #[cfg(feature = "tasks")]
    fn routable_task_subscription(&self, key: &CorrelationKey) -> Option<&PendingExecution> {
        self.routable_request(key)
            .filter(|pending| pending.subscription == Some(SubscriptionKind::Tasks))
    }

    fn retain_terminal(
        &mut self,
        key: (RequestId, u64),
        owner_dropped: OwnerDropped,
        record: ExecutionTerminalRecord,
        outcome: ExecutionOutcome,
    ) {
        let now = Instant::now();
        let expires_at = now.checked_add(DEFAULT_TOMBSTONE_RETENTION).unwrap_or(now);
        // A server can end an acknowledged stream with a cancellation alone.
        // Keep its earlier Tasks events charged until the listener drains them.
        // Raw waiters still observe cancellation, never a synthetic response.
        if outcome.is_err() {
            self.stream_notifications.remove(&key);
            #[cfg(feature = "tasks")]
            if record.terminal_reason != ExecutionTerminalReason::PeerSubscriptionTeardown
                || self
                    .task_subscriptions
                    .get(&key)
                    .is_none_or(|subscription| subscription.accepted_filter.is_none())
            {
                self.task_subscriptions.remove(&key);
            }
        }
        self.terminal_records.insert(key.clone(), record);
        self.terminal_retention.insert(
            key.clone(),
            TerminalRetention {
                expires_at,
                owner_dropped,
            },
        );
        self.completed.insert(key, outcome);
    }

    fn release_terminal(&mut self, key: &(RequestId, u64)) {
        self.completed.remove(key);
        self.terminal_records.remove(key);
        self.terminal_retention.remove(key);
        self.release_request_events(key);
    }

    fn release_request_events(&mut self, key: &(RequestId, u64)) {
        self.stream_notifications.remove(key);
        #[cfg(feature = "tasks")]
        self.task_subscriptions.remove(key);
    }

    // A direct read can be the first turn after expiry. Check only this
    // generation, leaving its correlation tombstone and live siblings alone.
    fn prepare_event_read(&mut self, execution: &RequestExecution<T>) -> (RequestId, u64) {
        let key = (execution.request_id.clone(), execution.generation);
        if self
            .terminal_retention
            .get(&key)
            .is_some_and(|receipt| receipt.expires_at <= Instant::now())
        {
            self.release_terminal(&key);
        }
        key
    }

    fn prune_retained_terminals(&mut self, now: Instant) {
        let released = self
            .terminal_retention
            .iter()
            .filter(|(_, receipt)| receipt.expires_at <= now || receipt.owner_dropped.get())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in released {
            self.release_terminal(&key);
        }
    }

    fn cancel_reverse_requests(&mut self) {
        for reverse_request in self.pending_reverse_requests.values() {
            reverse_request.cancellation.cancel();
        }
        self.pending_reverse_requests.clear();
        self.reverse_requests.clear();
    }

    fn fail_all(&mut self, error: McpError, reason: ExecutionTerminalReason) {
        self.finish_all(error, reason, ExecutorTerminalDisposition::Failed);
    }

    fn record_cancellation(&mut self, request_id: RequestId, reason: ExecutionTerminalReason) {
        // Observer backpressure must never block cancellation.
        if self.cancellation_events.len() >= MAX_RETAINED_PEER_ACTIVITY {
            let _ = self.cancellation_events.pop_front();
        }
        self.cancellation_events
            .push_back(CancellationRequested { request_id, reason });
    }

    /// Retire an abandoned generation without constructing a receipt that
    /// no waiter can consume. The caller owns the lock through selection.
    fn abandon_pending(
        &mut self,
        correlation_key: CorrelationKey,
        retention: Duration,
    ) -> McpResult<Option<PendingCancellationControl>> {
        let Some(pending) = self.pending.remove(&correlation_key) else {
            return Ok(None);
        };
        let key = (
            pending.record.request_id,
            pending.record.execution_generation,
        );
        self.release_request_events(&key);
        // A complete line can receive a reply during flush. Only a confirmed
        // flush authorizes a cancellation. The native write guard separately
        // fails the connection if the abandoned writer accepted bytes.
        if !pending.record.send_committed {
            return Ok(None);
        }
        let (request_id, generation) = key;
        let now = Instant::now();
        self.tombstones.insert(
            correlation_key,
            Tombstone {
                generation,
                expires_at: now.checked_add(retention).unwrap_or(now),
                subscription: pending.subscription,
                retain_late_response_diagnostic: false,
            },
        );
        self.record_cancellation(request_id.clone(), ExecutionTerminalReason::CallerDropped);
        if pending.method == INITIALIZE {
            return Ok(None);
        }
        let message = cancellation_control_message_for_era(self.result_peer_era, &request_id)?;
        Ok(Some(PendingCancellationControl {
            request_id,
            generation,
            message,
        }))
    }

    fn finish_all(
        &mut self,
        error: McpError,
        reason: ExecutionTerminalReason,
        disposition: ExecutorTerminalDisposition,
    ) {
        if self.terminal_error.set(error.clone()).is_err() {
            return;
        }
        self.terminal_disposition = Some(disposition);
        self.tombstones.clear();
        self.cancel_reverse_requests();
        self.prune_retained_terminals(Instant::now());
        self.deferred_cancellations.clear();
        self.deferred_rejections.clear();
        let pending = std::mem::take(&mut self.pending);
        for (_, pending) in pending {
            // Connection failure can arrive without a final service turn.
            // Observe local stops before handing the error to live siblings.
            let abandoned = pending.owner_dropped.get();
            let caller_stopped = !abandoned && pending.caller_stopped();
            let key = (
                pending.record.request_id,
                pending.record.execution_generation,
            );
            if abandoned {
                self.release_request_events(&key);
                // A contended Drop left no waiter. As on the uncontended
                // path, an unpublished reservation has no observer event.
                if pending.record.send_committed {
                    self.record_cancellation(key.0, ExecutionTerminalReason::CallerDropped);
                }
                continue;
            }
            let (terminal_state, terminal_reason, outcome_error) = if caller_stopped {
                self.record_cancellation(key.0.clone(), ExecutionTerminalReason::CallerCancelled);
                (
                    ExecutionTerminalState::Cancelled,
                    ExecutionTerminalReason::CallerCancelled,
                    McpError::request_cancelled(),
                )
            } else {
                (ExecutionTerminalState::Failed, reason, error.clone())
            };
            self.retain_terminal(
                key,
                pending.owner_dropped,
                ExecutionTerminalRecord {
                    terminal_state,
                    terminal_reason,
                    final_delivered: false,
                    cancellation_committed: caller_stopped,
                    cancellation_transport_attempts: 0,
                    local_cancellation_event: caller_stopped,
                    waiter_release: true,
                    // The connection is terminal: neither late-frame
                    // correlation nor a deferred control may survive it.
                    tombstone: false,
                },
                Err(outcome_error),
            );
        }
    }
}

/// A transport-neutral request executor.
///
/// Multiple executions may be started before either is waited. The one
/// transport reader routes each final response by its exact request ID, so a
/// reordered final response becomes available to its owner rather than being
/// consumed by the request currently driving the reader.
///
/// [`OperatorSnapshot::capture`] observes this executor as an
/// [`OperatorExecutorSnapshot`], including its selected era, lifecycle, request
/// slots, and retained correlations. Capture uses a non-waiting lock and never
/// performs I/O, runs maintenance, reserves capacity, or copies peer data. A
/// clone observes the same generation even after shutdown. `Ready` describes
/// structural admission only, not a promise of a free request slot or a live
/// transport peer. Retained expiry and abandoned-owner charges are released by
/// ordinary executor service turns, not by observation.
#[derive(Debug)]
pub struct RequestExecutor<T> {
    state: SharedExecutorState<T>,
    tombstone_retention: Duration,
    max_in_flight: usize,
    max_correlations: usize,
}

impl<T> Clone for RequestExecutor<T> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            tombstone_retention: self.tombstone_retention,
            max_in_flight: self.max_in_flight,
            max_correlations: self.max_correlations,
        }
    }
}

impl<T> OperatorSnapshotSource<OperatorExecutorCapacity> for RequestExecutor<T> {
    fn operator_snapshot(&self) -> Result<OperatorExecutorSnapshot, OperatorSnapshotError> {
        let state = self.state.inner.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => OperatorSnapshotError::Busy,
            TryLockError::Poisoned(_) => OperatorSnapshotError::Poisoned,
        })?;
        let generation = state
            .operator_generation
            .ok_or(OperatorSnapshotError::GenerationExhausted)?;
        let captured_at = Instant::now();
        let profile = match state.result_peer_era {
            ResultPeerEra::Modern => OperatorProfile::Modern,
            ResultPeerEra::Legacy => OperatorProfile::Legacy2024,
        };
        // Successful shutdown installs a synthetic terminal_error to wake
        // consumers. It is a stopped executor, not a connection failure.
        let executor_state = if state.terminal_disposition
            == Some(ExecutorTerminalDisposition::Failed)
            || state.shutdown_error.is_some()
        {
            OperatorExecutorState::Failed
        } else if state.shutdown
            || state.terminal_disposition == Some(ExecutorTerminalDisposition::OwnerStopped)
        {
            OperatorExecutorState::Stopped
        } else if state.terminal_error.get().is_some() {
            OperatorExecutorState::Failed
        } else if state.next_generation == u64::MAX {
            OperatorExecutorState::GenerationExhausted
        } else {
            OperatorExecutorState::Running
        };
        let capacity = state.admission_capacity(self.max_in_flight, self.max_correlations);
        Ok(OperatorSnapshot::request_executor(
            captured_at,
            generation,
            profile,
            executor_state,
            capacity.requests,
            capacity.correlations,
        ))
    }
}

impl<T> RequestExecutor<T>
where
    T: Transport,
{
    /// Creates an executor with the frozen CLT-01 A correlation bounds.
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self::with_result_peer_era(transport, ResultPeerEra::Legacy)
    }

    /// Creates an executor bound to the negotiated peer era.
    ///
    /// The caller must select this from the completed initialize handshake and
    /// keep it immutable for the connection. The era controls exact result
    /// decoding and whether legacy server-to-client requests reach the
    /// handler boundary. [`Self::new`] retains the legacy-era default for
    /// callers that have not yet integrated negotiation.
    #[must_use]
    pub fn with_result_peer_era(transport: T, result_peer_era: ResultPeerEra) -> Self {
        Self::with_source_frame_receiver(transport, result_peer_era, None)
    }

    /// Creates an executor for a transport whose MCP era was already selected.
    ///
    /// Custom transports must complete their own bounded handshake before
    /// constructing this executor. The selected era is then immutable for the
    /// connection: modern executions use final-result decoding plus
    /// request-owned progress and subscription handling, while exact legacy
    /// executions retain the 2024-11-05 compatibility path. This constructor
    /// deliberately has no `Auto` policy or retry surface, so it cannot replay
    /// requests across transport instances.
    #[must_use]
    pub fn with_protocol_era(transport: T, protocol_era: ProtocolEra) -> Self {
        Self::with_result_peer_era(transport, protocol_era.into())
    }

    /// Creates an executor whose one transport reader can retain admitted
    /// source frames.
    ///
    /// The receiver remains owned by this executor's transport; callers use
    /// this only for a transport that has already selected one immutable peer
    /// era. Passing `None` retains the ordinary typed [`Transport`] ingress
    /// behavior used by [`Self::new`] and [`Self::with_result_peer_era`].
    #[must_use]
    pub fn with_source_frame_receiver(
        transport: T,
        result_peer_era: ResultPeerEra,
        receive_frame: Option<fn(&mut T, &Cx) -> Result<ReceivedTransportFrame, TransportError>>,
    ) -> Self {
        Self {
            state: SharedExecutorState::new(ExecutorState {
                transport,
                operator_generation: reserve_operator_generation(
                    &NEXT_EXECUTOR_OPERATOR_GENERATION,
                ),
                external_codec: None,
                receive_frame,
                ingress_owner: IngressOwner::Unclaimed,
                next_frame_before: None,
                queued_before_request: 0,
                pending: HashMap::new(),
                sequential_progress: Weak::new(),
                completed: HashMap::new(),
                tombstones: HashMap::new(),
                notifications: PeerQueue::new(),
                reverse_requests: VecDeque::new(),
                pending_reverse_requests: HashMap::new(),
                stream_notifications: RequestStreams::default(),
                uncorrelated_responses: PeerQueue::new(),
                terminal_records: HashMap::new(),
                terminal_retention: HashMap::new(),
                cancellation_events: VecDeque::new(),
                deferred_cancellations: VecDeque::new(),
                deferred_rejections: VecDeque::new(),
                #[cfg(feature = "tasks")]
                task_subscriptions: HashMap::new(),
                #[cfg(feature = "tasks")]
                task_subscription_bytes: Arc::new(AtomicUsize::new(0)),
                next_generation: 0,
                result_peer_era,
                terminal_error: Arc::new(OnceLock::new()),
                #[cfg(unix)]
                stdio_supervision_generation: None,
                #[cfg(unix)]
                stdio_send_disconnect: None,
                terminal_disposition: None,
                shutdown: false,
                shutdown_error: None,
            }),
            tombstone_retention: DEFAULT_TOMBSTONE_RETENTION,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT_EXECUTIONS,
            max_correlations: DEFAULT_MAX_RESPONSE_CORRELATIONS,
        }
    }

    /// Returns the immutable peer era governing this multiplexed connection.
    #[must_use]
    pub fn result_peer_era(&self) -> ResultPeerEra {
        self.state.borrow().result_peer_era
    }

    /// Selects externally owned ingress and writes before any execution exists.
    /// The connection must commit requests and deferred controls through the
    /// corresponding callbacks; no queued message counts as a successful send.
    pub(crate) fn with_external_driver(
        transport: T,
        era: ProtocolEra,
        outbound_codec: fastmcp_transport::Codec,
    ) -> Self {
        let executor = Self::with_protocol_era(transport, era);
        {
            let mut state = executor.state.borrow_mut();
            state.external_codec = Some(outbound_codec);
            state.ingress_owner = IngressOwner::ExternalDriver;
        }
        executor
    }

    /// Commits a request through an already reserved, synchronous publication.
    /// `Continue(request)` means a control must precede this request.
    /// That outcome performs no publication or request/generation allocation.
    pub(crate) fn execute_external(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: Request,
        timeout_policy: RequestTimeoutPolicy,
        commit: impl FnOnce(&JsonRpcMessage) -> Result<(), TransportError>,
    ) -> McpResult<Publication<RequestExecution<T>>> {
        timeout_policy.validate()?;
        if !self.state.borrow().has_external_writer() {
            return Err(McpError::invalid_request(
                "Executor does not own external writes",
            ));
        }
        self.execute_with_commit(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(timeout_policy),
            Some(cancellation.clone()),
            None,
            |_, _, message| commit(message).map_err(TransportSendError::Uncertain),
        )
    }

    /// Commits an extension request with its result authority already attached.
    /// A deferred control retains publication priority without consuming an ID
    /// generation or allowing a request to escape its admitted result owner.
    pub(crate) fn execute_external_extension(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: Request,
        timeout_policy: RequestTimeoutPolicy,
        admission: ClientExtensionResultAdmission,
        commit: impl FnOnce(&JsonRpcMessage) -> Result<(), TransportError>,
    ) -> McpResult<Publication<RequestExecution<T>>> {
        timeout_policy.validate()?;
        admission.validate_request(self.protocol_era(), &request.method)?;
        if !self.state.borrow().has_external_writer() {
            return Err(McpError::invalid_request(
                "Executor does not own external writes",
            ));
        }
        self.execute_with_commit(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(timeout_policy),
            Some(cancellation.clone()),
            Some(admission),
            |_, _, message| commit(message).map_err(TransportSendError::Uncertain),
        )
    }

    /// Commits a request-owned subscription on an externally driven connection.
    /// Its originating caller and token remain authoritative while other
    /// executions drive ingress, and only validated events reset its idle bound.
    pub(crate) fn execute_external_subscription(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: Request,
        timeout_policy: SubscriptionTimeoutPolicy,
        commit: impl FnOnce(&JsonRpcMessage) -> Result<(), TransportError>,
    ) -> McpResult<Publication<RequestExecution<T>>> {
        timeout_policy.validate()?;
        if !self.state.borrow().has_external_writer()
            || self.protocol_era() != ProtocolEra::Modern2026
            || request.method != SUBSCRIPTIONS_LISTEN
        {
            return Err(McpError::invalid_params(
                "External subscription execution requires modern subscriptions/listen",
            ));
        }
        CoreRequest::decode(
            ProtocolEra::Modern2026,
            &request.method,
            request.params.as_ref(),
        )
        .map_err(|_| McpError::invalid_params("Invalid modern subscription request"))?;
        self.execute_with_commit(
            cx,
            request,
            ExecutionTimeoutPolicy::Subscription {
                policy: timeout_policy,
                retained_absolute_deadline: None,
            },
            Some(cancellation.clone()),
            None,
            |_, _, message| commit(message).map_err(TransportSendError::Uncertain),
        )
    }

    /// Reserves an external request before its asynchronous frame write.
    ///
    /// `stage` stores exactly one bounded message in the connection-owned
    /// writer. It is not publication. The driver must call
    /// `confirm_external_commit` after a successful flush. An abandoned
    /// uncommitted owner releases its slot without emitting cancellation;
    /// abandoning a partial write must additionally fail the connection.
    pub(crate) fn prepare_external(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: Request,
        policy: ExternalExecutionPolicy,
        stage: impl FnOnce(&JsonRpcMessage) -> Result<(), TransportError>,
    ) -> McpResult<Publication<RequestExecution<T>>> {
        if !self.state.borrow().has_external_writer() {
            return Err(McpError::invalid_request(
                "Executor does not own external writes",
            ));
        }
        let (timeout_policy, admission) = match policy {
            ExternalExecutionPolicy::Request(policy) => {
                policy.validate()?;
                (ExecutionTimeoutPolicy::Request(policy), None)
            }
            ExternalExecutionPolicy::Extension(policy, admission) => {
                policy.validate()?;
                admission.validate_request(self.protocol_era(), &request.method)?;
                (ExecutionTimeoutPolicy::Request(policy), Some(admission))
            }
            ExternalExecutionPolicy::Subscription(policy) => {
                policy.validate()?;
                if self.protocol_era() != ProtocolEra::Modern2026
                    || request.method != SUBSCRIPTIONS_LISTEN
                {
                    return Err(McpError::invalid_params(
                        "External subscription execution requires modern subscriptions/listen",
                    ));
                }
                CoreRequest::decode(
                    ProtocolEra::Modern2026,
                    &request.method,
                    request.params.as_ref(),
                )
                .map_err(|_| McpError::invalid_params("Invalid modern subscription request"))?;
                (
                    ExecutionTimeoutPolicy::Subscription {
                        policy,
                        retained_absolute_deadline: None,
                    },
                    None,
                )
            }
        };
        self.execute_with_commit_mode(
            cx,
            request,
            timeout_policy,
            Some(cancellation.clone()),
            admission.map(ExecutionRegistration::Extension),
            false,
            None,
            |_, _, message| stage(message).map_err(TransportSendError::Uncertain),
        )
    }

    /// The sole external writer invokes this synchronously at the end of
    /// the staged line, before it can drive ingress during a pending flush.
    pub(crate) fn external_frame_written(&self, message: &JsonRpcMessage, partial_document: bool) {
        if let JsonRpcMessage::Request(request) = message
            && let Some(id) = &request.id
            && let Ok(key) = id.correlation_key()
        {
            let mut state = self.state.borrow_mut();
            let Some(pending) = state.pending.get_mut(&key) else {
                return;
            };
            pending.frame_written = true;
            if partial_document {
                let generation = pending.record.execution_generation;
                state.next_frame_before.get_or_insert(generation);
            }
        }
    }

    /// The sole Memory reader cannot advance between the permit commit and
    /// this update. A fresh snapshot already includes any unconsumed prefix.
    pub(super) fn exclude_queued_notifications(&self, frames: usize) {
        if frames != 0 {
            self.state.borrow_mut().queued_before_request = frames;
        }
    }

    /// A listener consumed the document outside `drive_frame_observed`.
    pub(crate) fn finish_subscription_frame(&self) {
        self.state.borrow_mut().finish_external_frame();
    }

    /// Arms the reserved request's clocks at the actual frame commitment.
    /// A response already received while flushing remains the first terminal.
    pub(crate) fn confirm_external_commit(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<()> {
        execution.ensure_owner(&self.state)?;
        let key = execution.request_id.correlation_key().map_err(|_| {
            McpError::invalid_params("External commitment requires a valid request ID")
        })?;
        let mut state = self.state.borrow_mut();
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        let Some(pending) = state.pending.get_mut(&key) else {
            // Ingress stays live during a backpressured flush. A peer can
            // finish its response after seeing the complete line but before
            // the local writer's flush future completes.
            return Ok(());
        };
        if pending.record.execution_generation != execution.generation
            || pending.record.send_committed
        {
            return Err(McpError::invalid_request(
                "External request frame was already committed",
            ));
        }
        let committed_at = Instant::now();
        let absolute = committed_at
            .checked_add(pending.timeout_policy.absolute_timeout())
            .ok_or_else(|| {
                McpError::internal_error("Client absolute deadline exceeds clock range")
            })?;
        pending.record.absolute_deadline = pending
            .timeout_policy
            .retained_absolute_deadline()
            .map_or(absolute, |retained| absolute.min(retained));
        pending.record.idle_deadline = committed_at
            .checked_add(pending.timeout_policy.idle_timeout())
            .ok_or_else(|| McpError::internal_error("Client idle deadline exceeds clock range"))?
            .min(pending.record.absolute_deadline);
        pending.frame_written = true;
        pending.record.send_committed = true;
        #[cfg(unix)]
        if matches!(
            pending.timeout_policy,
            ExecutionTimeoutPolicy::Subscription { .. }
        ) {
            execution.subscription_lifetime = Some(Arc::new(SubscriptionLifetime {
                caller: pending.caller.clone(),
                request_cancellation: pending.request_cancellation.clone(),
                absolute_deadline: pending.record.absolute_deadline,
            }));
        }
        Ok(())
    }

    /// Clones the bounded front control without claiming a successful write.
    /// Only a completed frame may consume it via `confirm_external_control`.
    pub(crate) fn next_external_control(&self) -> McpResult<Option<PreparedExternalControl>> {
        let state = self.state.borrow();
        if !state.has_external_writer() {
            return Err(McpError::invalid_request(
                "Executor does not own external writes",
            ));
        }
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        Ok(state
            .deferred_cancellations
            .front()
            .map(|control| PreparedExternalControl::Cancellation {
                request_id: control.request_id.clone(),
                generation: control.generation,
                message: Box::new(control.message.clone()),
            })
            .or_else(|| {
                state
                    .deferred_rejections
                    .front()
                    .cloned()
                    .map(PreparedExternalControl::Rejection)
            }))
    }

    /// Confirms the exact queue entry written before another ingress turn
    /// could add higher-priority work to the other control queue.
    pub(crate) fn confirm_external_control(
        &self,
        control: PreparedExternalControl,
    ) -> McpResult<()> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        match control {
            PreparedExternalControl::Cancellation {
                request_id,
                generation,
                ..
            } => {
                let exact = state.deferred_cancellations.front().is_some_and(|front| {
                    front.request_id == request_id && front.generation == generation
                });
                if !exact {
                    return Err(McpError::internal_error(
                        "Native control lost its cancellation owner",
                    ));
                }
                state.deferred_cancellations.pop_front();
                if let Some(record) = state.terminal_records.get_mut(&(request_id, generation)) {
                    record.cancellation_transport_attempts =
                        record.cancellation_transport_attempts.saturating_add(1);
                }
            }
            PreparedExternalControl::Rejection(message) => {
                if !state
                    .deferred_rejections
                    .front()
                    .is_some_and(|front| Arc::ptr_eq(front, &message))
                {
                    return Err(McpError::internal_error(
                        "Native control lost its rejection owner",
                    ));
                }
                state.deferred_rejections.pop_front();
            }
        }
        Ok(())
    }

    /// Publishes one already-admitted modern notification without allocating a
    /// request ID, result waiter, execution generation, or correlation charge.
    /// Ordinary owner maintenance and deferred controls precede application I/O.
    pub(crate) fn send_notification(&self, cx: &Cx, notification: JsonRpcRequest) -> McpResult<()> {
        self.send_notification_with_commit(
            cx,
            None,
            notification,
            false,
            |transport, cx, message| transport.send_with_commit_status(cx, message),
        )?
        .break_value()
        .ok_or_else(|| {
            McpError::internal_error("Synchronous notification publication was deferred")
        })
    }

    /// Publishes through an owned asynchronous channel's reserved send permit.
    /// `Continue(notification)` returns the document when a control must
    /// be flushed first. The unused permit is released without publication.
    pub(crate) fn send_external_notification(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        notification: JsonRpcRequest,
        commit: impl FnOnce(&JsonRpcMessage) -> Result<(), TransportError>,
    ) -> McpResult<Publication<()>> {
        self.send_notification_with_commit(
            cx,
            Some(cancellation),
            notification,
            true,
            |_, _, message| commit(message).map_err(TransportSendError::Uncertain),
        )
    }

    fn send_notification_with_commit(
        &self,
        cx: &Cx,
        cancellation: Option<&McpRequestCancellation>,
        notification: JsonRpcRequest,
        external_writes: bool,
        commit: impl FnOnce(&mut T, &Cx, &JsonRpcMessage) -> Result<(), TransportSendError>,
    ) -> McpResult<Publication<()>> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        let checkpoint = || {
            if cx.checkpoint().is_err()
                || cancellation.is_some_and(McpRequestCancellation::is_cancel_requested)
                || (cancellation.is_some()
                    && cx
                        .budget()
                        .deadline
                        .is_some_and(|deadline| cx.now() >= deadline))
            {
                Err(McpError::request_cancelled())
            } else {
                Ok(())
            }
        };
        checkpoint()?;
        if notification.id.is_some() || notification.validate().is_err() {
            return Err(McpError::invalid_params(
                "Notification publication requires a valid id-less JSON-RPC notification",
            ));
        }
        // Reject malformed or oversized local messages before servicing any
        // unrelated owner or entering a transport's potentially pending write.
        fastmcp_transport::Codec::new()
            .encode_request(&notification)
            .map_err(|error| transport_error_to_mcp(TransportError::Codec(error)))?;
        let mut state = self.state.borrow_mut();
        if state.has_external_writer() != external_writes {
            return Err(McpError::invalid_request(
                "Notification publication does not own this executor's write path",
            ));
        }
        if state.result_peer_era != ResultPeerEra::Modern {
            return Err(McpError::invalid_params(
                "Final extension notifications require the modern protocol era",
            ));
        }
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        if state.shutdown {
            return Err(McpError::internal_error(
                "Client request executor is shut down",
            ));
        }
        self.service_pending_locked(cx, &mut state, None)?;
        self.finish_control_turn_locked(cx, &mut state)?;
        checkpoint()?;
        if external_writes && state.deferred_control_count() != 0 {
            return Ok(ControlFlow::Continue(notification));
        }
        commit(
            &mut state.transport,
            cx,
            &JsonRpcMessage::Request(notification),
        )
        .map_err(|error| self.handle_application_send_error_locked(cx.cx, &mut state, error))?;
        Ok(ControlFlow::Break(()))
    }

    /// Services original caller lifetimes without attempting transport I/O.
    pub(crate) fn has_external_controls(&self, cx: &Cx) -> McpResult<bool> {
        self.poll_timeouts_at(cx, Instant::now())?;
        Ok(self.state.borrow().deferred_control_count() != 0)
    }

    /// Publishes the front control without removing it on known-unsent failure.
    /// The callback must be an atomic nonblocking commit, never an async wait.
    pub(crate) fn commit_external_control(
        &self,
        commit: impl FnOnce(&JsonRpcMessage) -> Result<(), TransportError>,
    ) -> McpResult<bool> {
        let mut state = self.state.borrow_mut();
        if !state.has_external_writer() {
            return Err(McpError::invalid_request(
                "Executor does not own external writes",
            ));
        }
        if let Some(control) = state.deferred_cancellations.front() {
            commit(&control.message).map_err(transport_error_to_mcp)?;
            let control = state
                .deferred_cancellations
                .pop_front()
                .expect("committed control");
            if let Some(record) = state
                .terminal_records
                .get_mut(&(control.request_id, control.generation))
            {
                record.cancellation_transport_attempts =
                    record.cancellation_transport_attempts.saturating_add(1);
            }
            return Ok(true);
        }
        if let Some(rejection) = state.deferred_rejections.front() {
            commit(rejection).map_err(transport_error_to_mcp)?;
            state.deferred_rejections.pop_front();
            return Ok(true);
        }
        Ok(false)
    }

    /// Returns the immutable MCP era selected before this executor was built.
    #[must_use]
    pub fn protocol_era(&self) -> ProtocolEra {
        match self.result_peer_era() {
            ResultPeerEra::Legacy => ProtocolEra::Legacy2024,
            ResultPeerEra::Modern => ProtocolEra::Modern2026,
        }
    }

    /// Returns whether an admitted final response belongs to this executor.
    ///
    /// A connection-owned ingress arbiter uses this before handing a response
    /// frame to the executor. Retained tombstones count as owned so a late
    /// exact final cannot fall through to an adjacent request registry.
    pub(crate) fn owns_response_id(&self, response_id: &RequestId) -> bool {
        let Ok(key) = response_id.correlation_key() else {
            return false;
        };
        let state = self.state.borrow();
        state.pending.contains_key(&key) || state.tombstones.contains_key(&key)
    }

    /// Whether this exact canonical ID belongs to a retired listen operation.
    /// Reuses the bounded response tombstones rather than retaining a separate
    /// set of subscription identities. An ordinary request grants no event
    /// suppression authority, and expired records are never treated as live.
    pub(crate) fn is_retired_subscription_id(&self, subscription_id: &RequestId) -> bool {
        subscription_id
            .correlation_key()
            .is_ok_and(|key| self.state.borrow().retired_subscription(&key).is_some())
    }

    /// Reserve a blocking stdio call's token before publication. The sole
    /// Client reader holds the strong reference through its response wait,
    /// so every return path releases ownership without reacquiring a lock.
    pub(super) fn reserve_sequential_progress(
        &self,
        connection_cx: &Cx,
        params: &Value,
        caller: &Cx,
        cancellation: Option<&McpRequestCancellation>,
        operation_deadline: Option<Instant>,
    ) -> McpResult<Option<Arc<CorrelationKey>>> {
        let Some(marker) = advertised_progress_marker(Some(params)) else {
            return Ok(None);
        };
        let key = progress_marker_key(&marker)
            .ok_or_else(|| McpError::invalid_params("Invalid progress token"))?;
        // A clone may be holding the state lock through a pipe write.
        // Keep cancellation and operation deadlines effective while waiting.
        let started = Instant::now();
        let check_caller = || {
            crate::check_request_cancellation(caller, cancellation)?;
            if operation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(request_timeout_error(RequestTimeoutSource::Absolute));
            }
            if started.elapsed() >= crate::CHILD_STDIO_COMMIT_TIMEOUT {
                return Err(McpError::internal_error("Progress admission timed out"));
            }
            Ok(())
        };
        let mut state = loop {
            check_caller()?;
            match self.state.inner.try_lock() {
                Ok(state) => break state,
                Err(TryLockError::Poisoned(_)) => {
                    return Err(McpError::internal_error("Request executor state poisoned"));
                }
                Err(TryLockError::WouldBlock) => {
                    std::thread::park_timeout(Duration::from_millis(1));
                }
            }
        };
        // As for executor admission, retire stopped owners before deciding
        // whether the token is live. The connection owns their control writes.
        let turn = ExecutionTurn::new(connection_cx);
        self.service_pending_locked(&turn, &mut state, None)?;
        check_caller()?;
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        if state.shutdown || !state.deferred_cancellations.is_empty() {
            return Err(McpError::internal_error(
                "Cannot publish progress while executor controls are unavailable",
            ));
        }
        state.check_progress_available(&key)?;
        // Only one blocking call can hold the mutable Client borrow.
        if state.sequential_progress.strong_count() != 0 {
            return Err(McpError::internal_error(
                "Blocking stdio progress already has an owner",
            ));
        }
        let owner = Arc::new(key);
        state.sequential_progress = Arc::downgrade(&owner);
        Ok(Some(owner))
    }

    /// Returns whether a progress notification names one live executor owner.
    ///
    /// The caller must still pass the full admitted frame to [`Self::drive_frame`]
    /// so semantic validation, stream retention, and idle-deadline policy
    /// remain centralized here.
    pub(crate) fn owns_progress_notification(&self, notification: &JsonRpcRequest) -> bool {
        if notification.id.is_some() || notification.method != "notifications/progress" {
            return false;
        }
        let Some(marker) = progress_notification_marker(notification) else {
            return false;
        };
        let Some(progress_key) = progress_marker_key(&marker) else {
            return false;
        };
        self.state.borrow().progress_owner(&progress_key).is_some()
    }

    /// Selects only an inert extension notification candidate for ingress.
    /// The complete source frame must still pass `drive_frame`, which rechecks
    /// caller lifetime and the frozen negotiation before queueing any event.
    pub(crate) fn owns_extension_notification(&self, notification: &JsonRpcRequest) -> bool {
        self.state.borrow().routable_requests().any(|pending| {
            pending.extension_result.as_ref().is_some_and(|admission| {
                admission
                    .matches_notification_candidate(notification, &pending.record.correlation_key)
            })
        })
    }

    /// Returns whether a modern server cancellation names this executor's live
    /// `subscriptions/listen` owner.
    ///
    /// Final MCP limits server-originated wire cancellation to that stream.
    /// A connection ingress arbiter uses this predicate before handing the
    /// complete admitted frame to [`Self::drive_frame`], which performs the
    /// terminal transition. Foreign, malformed, and metadata-conflicting
    /// controls deliberately remain outside this executor.
    pub(crate) fn owns_modern_subscription_cancellation(
        &self,
        notification: &JsonRpcRequest,
    ) -> bool {
        let state = self.state.borrow();
        if state.result_peer_era != ResultPeerEra::Modern {
            return false;
        }
        let Ok(CancellationWireMessage::Modern2026 { params, .. }) =
            CancellationWireMessage::decode(
                ProtocolEra::Modern2026,
                CancellationSender::Server,
                notification,
            )
        else {
            return false;
        };
        state.owns_subscription_teardown(&params.request_id)
    }

    /// Starts one request-owned execution after its request is committed.
    ///
    /// `request` must be a JSON-RPC request with an ID. Notifications have no
    /// final result slot and are intentionally rejected by this surface.
    /// The originating `cx` remains binding until the terminal election.
    /// Service turns observe its cancellation and budget exhaustion even when
    /// driven through another caller or a cloned executor. This synchronous
    /// API installs no background observer and cannot preempt a blocking
    /// transport read; callers must continue servicing the executor.
    /// A finite poll quota bounds this call, including deferred control work.
    /// This local admission bound applies even inside `Cx::masked` without
    /// mutating the caller's shared cancellation state. Runtime cancellation
    /// and deadline delivery still follow the original `Cx` mask semantics.
    pub fn execute(&self, cx: &Cx, request: Request) -> McpResult<RequestExecution<T>> {
        self.execute_with_timeout_policy(cx, request, RequestTimeoutPolicy::default())
    }

    /// Starts an execution with a per-request bounded timeout policy.
    pub fn execute_with_timeout_policy(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: RequestTimeoutPolicy,
    ) -> McpResult<RequestExecution<T>> {
        timeout_policy.validate()?;
        self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(timeout_policy),
            None,
            None,
            None,
        )
    }

    /// Starts one request with its own cancellation token and response deadlines.
    ///
    /// The token is retained before publication, so service turns driven by
    /// another caller still retire only this execution. A token cancelled
    /// before admission neither allocates a waiter nor publishes a request.
    pub fn execute_with_cancellation_and_timeout_policy(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: Request,
        timeout_policy: RequestTimeoutPolicy,
    ) -> McpResult<RequestExecution<T>> {
        timeout_policy.validate()?;
        self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(timeout_policy),
            Some(cancellation),
            None,
            None,
        )
    }

    /// Starts an extension execution with its frozen result authority already
    /// attached. Ordinary callers cannot install this receipt after a send or
    /// borrow it for a core method or another protocol era.
    pub(crate) fn execute_final_extension_with_timeout_policy(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: RequestTimeoutPolicy,
        admission: ClientExtensionResultAdmission,
    ) -> McpResult<RequestExecution<T>> {
        timeout_policy.validate()?;
        admission.validate_request(self.protocol_era(), &request.method)?;
        self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(timeout_policy),
            None,
            Some(ExecutionRegistration::Extension(admission)),
            None,
        )
    }

    /// Starts a synchronous extension publication with its original caller and
    /// explicit cancellation domain installed before any bytes reach the peer.
    /// Other driver contexts cannot extend that execution's lifetime.
    pub(crate) fn execute_final_extension_with_cancellation_and_timeout_policy(
        &self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: Request,
        timeout_policy: RequestTimeoutPolicy,
        admission: ClientExtensionResultAdmission,
    ) -> McpResult<RequestExecution<T>> {
        timeout_policy.validate()?;
        admission.validate_request(self.protocol_era(), &request.method)?;
        self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(timeout_policy),
            Some(cancellation),
            Some(ExecutionRegistration::Extension(admission)),
            None,
        )
    }

    /// Re-establishes a listener without renewing its original authority.
    /// The owner supplies the original caller, token and send-commit deadline;
    /// a stopped lifetime is rejected before any application write.
    /// Valid acknowledgements and accepted subscription events may restart its
    /// idle timer. Progress and unrelated traffic never extend a subscription.
    pub(crate) fn execute_subscription_with_retained_lifetime(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: SubscriptionTimeoutPolicy,
        cancellation: Option<&McpRequestCancellation>,
        absolute_deadline: Option<Instant>,
    ) -> McpResult<RequestExecution<T>> {
        timeout_policy.validate()?;
        if self.protocol_era() != ProtocolEra::Modern2026 || request.method != SUBSCRIPTIONS_LISTEN
        {
            return Err(McpError::invalid_params(
                "Subscription timeout policy requires modern subscriptions/listen",
            ));
        }
        CoreRequest::decode(
            ProtocolEra::Modern2026,
            &request.method,
            request.params.as_ref(),
        )
        .map_err(|_| McpError::invalid_params("Invalid modern subscription request"))?;
        self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Subscription {
                policy: timeout_policy,
                retained_absolute_deadline: absolute_deadline,
            },
            cancellation,
            None,
            None,
        )
    }

    fn execute_with_deadline_policy(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: ExecutionTimeoutPolicy,
        request_cancellation: Option<&McpRequestCancellation>,
        registration: Option<ExecutionRegistration>,
        before_commit: Option<&dyn Fn() -> McpResult<()>>,
    ) -> McpResult<RequestExecution<T>> {
        if self.state.borrow().has_external_writer() {
            return Err(McpError::invalid_request(
                "External executor requires a committed publication callback",
            ));
        }
        self.execute_with_commit_mode(
            cx,
            request,
            timeout_policy,
            request_cancellation.cloned(),
            registration,
            true,
            before_commit,
            |transport, cx, message| transport.send_with_commit_status(cx, message),
        )?
        .break_value()
        .ok_or_else(|| McpError::internal_error("Synchronous executor deferred its own send"))
    }

    fn execute_with_commit(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: ExecutionTimeoutPolicy,
        request_cancellation: Option<McpRequestCancellation>,
        extension_result: Option<ClientExtensionResultAdmission>,
        commit: impl FnOnce(&mut T, &Cx, &JsonRpcMessage) -> Result<(), TransportSendError>,
    ) -> McpResult<Publication<RequestExecution<T>>> {
        self.execute_with_commit_mode(
            cx,
            request,
            timeout_policy,
            request_cancellation,
            extension_result.map(ExecutionRegistration::Extension),
            true,
            None,
            commit,
        )
    }

    fn execute_with_commit_mode(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: ExecutionTimeoutPolicy,
        request_cancellation: Option<McpRequestCancellation>,
        registration: Option<ExecutionRegistration>,
        send_committed: bool,
        before_commit: Option<&dyn Fn() -> McpResult<()>>,
        commit: impl FnOnce(&mut T, &Cx, &JsonRpcMessage) -> Result<(), TransportSendError>,
    ) -> McpResult<Publication<RequestExecution<T>>> {
        timeout_policy.check_retained_lifetime()?;
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        if cx.checkpoint().is_err()
            || request_cancellation
                .as_ref()
                .is_some_and(McpRequestCancellation::is_cancel_requested)
            || (request_cancellation.is_some()
                && cx
                    .budget()
                    .deadline
                    .is_some_and(|deadline| cx.now() >= deadline))
        {
            return Err(McpError::request_cancelled());
        }
        // Validate the envelope before inspecting parameters or servicing
        // other owners. A custom transport may bypass the JSON codec.
        request.validate().map_err(McpError::invalid_params)?;
        let request_id = request.id.clone().ok_or_else(|| {
            McpError::invalid_params("Request execution requires a JSON-RPC request ID")
        })?;
        let correlation_key = request_id.correlation_key().map_err(|_| {
            McpError::invalid_params("Request execution requires a valid JSON-RPC request ID")
        })?;
        let advertised_progress_key = advertised_progress_marker(request.params.as_ref())
            .as_ref()
            .and_then(progress_marker_key);

        let mut state = self.state.borrow_mut();
        // Retire stopped request owners before a live sibling sends new
        // application work. Its fresh Cx is transport authority, not a way
        // to extend another execution's original lifetime.
        self.service_pending_locked(cx, &mut state, None)?;
        self.finish_control_turn_locked(cx, &mut state)?;
        if state.has_external_writer() && state.deferred_control_count() != 0 {
            return Ok(ControlFlow::Continue(request));
        }
        // Servicing a deferred control can exhaust this caller's remaining
        // budget. Do not admit another application write after that local
        // stop, even when a custom transport omits its own checkpoint.
        if cx.checkpoint().is_err() {
            return Err(McpError::request_cancelled());
        }
        state.prune_tombstones(Instant::now());
        state.prune_retained_terminals(Instant::now());
        if state.shutdown {
            return Err(McpError::internal_error(
                "Client request executor is shut down",
            ));
        }
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        if state.pending.contains_key(&correlation_key) {
            return Err(McpError::invalid_request("Duplicate in-flight request ID"));
        }
        if let Some(progress_key) = advertised_progress_key.as_ref() {
            state.check_progress_available(progress_key)?;
        }
        if state.tombstones.contains_key(&correlation_key) {
            return Err(McpError::invalid_request(
                "Tombstoned request ID cannot be reused",
            ));
        }
        if state
            .deferred_cancellations
            .iter()
            .any(|cancellation| cancellation.request_id.correlates_with(&request_id))
        {
            return Err(McpError::invalid_request(
                "Request ID still owns a queued cancellation control",
            ));
        }
        let capacity = state.admission_capacity(self.max_in_flight, self.max_correlations);
        if capacity.requests.is_saturated() {
            return Err(McpError::internal_error(
                "Client in-flight execution limit reached",
            ));
        }
        if capacity.correlations.is_saturated() {
            return Err(McpError::internal_error(
                "Client response correlation limit reached",
            ));
        }
        let generation = state
            .next_generation
            .checked_add(1)
            .ok_or_else(|| McpError::internal_error("Client execution generation exhausted"))?;
        // External publication is the ownership boundary. Maintenance and
        // admission above cannot extend the original caller's authority.
        if request_cancellation.as_ref().is_some_and(|cancellation| {
            cancellation.is_cancel_requested()
                || cx
                    .budget()
                    .deadline
                    .is_some_and(|deadline| cx.now() >= deadline)
                || cx.checkpoint().is_err()
        }) {
            return Err(McpError::request_cancelled());
        }
        // Maintenance or admission may have consumed the retained lifetime.
        // A fresh process is not authority for another listen after its cutoff.
        timeout_policy.check_retained_lifetime()?;
        // A local refusal here has no transport effects for this request.
        // Keep it outside the uncertain-send path and do not register an ID.
        if let Some(check) = before_commit {
            check()?;
        }
        let message = JsonRpcMessage::Request(request);
        commit(&mut state.transport, cx, &message)
            .map_err(|error| self.handle_application_send_error_locked(cx.cx, &mut state, error))?;
        let JsonRpcMessage::Request(request) = message else {
            unreachable!("the publisher only borrowed the request");
        };
        state.next_generation = generation;

        let committed_at = Instant::now();
        let idle_deadline = committed_at
            .checked_add(timeout_policy.idle_timeout())
            .ok_or_else(|| {
                McpError::internal_error("Client execution idle deadline exceeds the clock range")
            })?;
        let absolute_deadline = committed_at
            .checked_add(timeout_policy.absolute_timeout())
            .ok_or_else(|| {
                McpError::internal_error(
                    "Client execution absolute deadline exceeds the clock range",
                )
            })?;
        let absolute_deadline = timeout_policy
            .retained_absolute_deadline()
            .map_or(absolute_deadline, |retained| {
                absolute_deadline.min(retained)
            });
        let owner_dropped = OwnerDropped::new();
        #[cfg(unix)]
        let subscription_lifetime = (send_committed
            && matches!(timeout_policy, ExecutionTimeoutPolicy::Subscription { .. }))
        .then(|| {
            Arc::new(SubscriptionLifetime {
                caller: cx.cx.clone(),
                request_cancellation: request_cancellation.clone(),
                absolute_deadline,
            })
        });
        #[cfg(feature = "tasks")]
        let method = request.method.clone();
        let (extension_result, subscription) = match registration {
            Some(ExecutionRegistration::Extension(admission)) => (Some(admission), None),
            #[cfg(feature = "tasks")]
            Some(ExecutionRegistration::TaskSubscription(requested_filter)) => {
                state.task_subscriptions.insert(
                    (request_id.clone(), generation),
                    TaskSubscription {
                        requested_filter,
                        accepted_filter: None,
                        acknowledgement_delivered: false,
                        notifications: VecDeque::new(),
                        retained_bytes: 0,
                    },
                );
                (None, Some(SubscriptionKind::Tasks))
            }
            None => (
                None,
                (request.method == SUBSCRIPTIONS_LISTEN).then_some(SubscriptionKind::Core),
            ),
        };
        state.pending.insert(
            correlation_key.clone(),
            PendingExecution {
                frame_written: send_committed,
                caller: cx.cx.clone(),
                request_cancellation,
                record: PendingRequestRecord {
                    correlation_key,
                    request_id: request_id.clone(),
                    execution_generation: generation,
                    request_state: ExecutionTerminalState::Pending,
                    send_committed,
                    idle_deadline,
                    absolute_deadline,
                    terminal_state: ExecutionTerminalState::Pending,
                    cancellation_committed: false,
                    tombstone_generation: None,
                },
                owner_dropped: owner_dropped.clone(),
                timeout_policy,
                advertised_progress_key,
                last_progress: None,
                method: request.method,
                subscription,
                extension_result,
            },
        );

        Ok(ControlFlow::Break(RequestExecution {
            request_id,
            generation,
            owner_dropped,
            state: self.state.clone(),
            #[cfg(unix)]
            subscription_lifetime,
            #[cfg(feature = "tasks")]
            method,
            #[cfg(feature = "tasks")]
            params: request.params,
            #[cfg(feature = "tasks")]
            task_operation: None,
            tombstone_retention: self.tombstone_retention,
            completed: false,
        }))
    }

    #[cfg(feature = "tasks")]
    pub fn execute_task_tool_call(
        &self,
        cx: &Cx,
        request: Request,
    ) -> McpResult<RequestExecution<T>> {
        self.require_modern_tasks_era()?;
        let core_request = self.decode_final_core_request(&request)?;
        if core_request.method() != TOOLS_CALL {
            return Err(McpError::invalid_params(
                "Tasks tool execution requires a final tools/call request",
            ));
        }
        let mut execution = self.execute(cx, request)?;
        execution.task_operation = Some(TaskExecutionOperation::ToolCall);
        Ok(execution)
    }

    #[cfg(feature = "tasks")]
    pub fn execute_tasks_get(&self, cx: &Cx, request: Request) -> McpResult<RequestExecution<T>> {
        self.require_modern_tasks_era()?;
        let task = self.decode_tasks_get_request(&request)?;
        let mut execution = self.execute(cx, request)?;
        execution.task_operation = Some(TaskExecutionOperation::Get(task.task_id));
        Ok(execution)
    }

    /// Publish answers for a live input-required Task. A nonempty map must
    /// name at least one outstanding input. Empty and partial replies are valid.
    #[cfg(feature = "tasks")]
    pub fn execute_tasks_update(
        &self,
        cx: &Cx,
        request: Request,
        task: &Task,
    ) -> McpResult<RequestExecution<T>> {
        self.require_modern_tasks_era()?;
        Self::admit_tasks_update_request(&request, task)?;
        let policy = RequestTimeoutPolicy::default();
        policy.validate()?;
        let mut execution = self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Request(policy),
            None,
            None,
            Some(&|| crate::task_wait::admit_input_retention(task)),
        )?;
        execution.task_operation = Some(TaskExecutionOperation::Update);
        Ok(execution)
    }

    #[cfg(feature = "tasks")]
    pub fn execute_tasks_cancel(
        &self,
        cx: &Cx,
        request: Request,
    ) -> McpResult<RequestExecution<T>> {
        self.require_modern_tasks_era()?;
        self.decode_tasks_cancel_request(&request)?;
        let mut execution = self.execute(cx, request)?;
        execution.task_operation = Some(TaskExecutionOperation::Cancel);
        Ok(execution)
    }

    #[cfg(feature = "tasks")]
    pub fn execute_tasks_subscription(
        &self,
        cx: &Cx,
        request: Request,
    ) -> McpResult<RequestExecution<T>> {
        self.execute_tasks_subscription_with_timeout_policy(
            cx,
            request,
            SubscriptionTimeoutPolicy::default(),
        )
    }

    /// Starts an official Tasks listener with a bounded subscription lifetime.
    #[cfg(feature = "tasks")]
    pub fn execute_tasks_subscription_with_timeout_policy(
        &self,
        cx: &Cx,
        request: Request,
        timeout_policy: SubscriptionTimeoutPolicy,
    ) -> McpResult<RequestExecution<T>> {
        self.require_modern_tasks_era()?;
        let requested_filter = self.decode_tasks_subscription_request(&request)?;
        timeout_policy.validate()?;
        let mut execution = self.execute_with_deadline_policy(
            cx,
            request,
            ExecutionTimeoutPolicy::Subscription {
                policy: timeout_policy,
                retained_absolute_deadline: None,
            },
            None,
            Some(ExecutionRegistration::TaskSubscription(requested_filter)),
            None,
        )?;
        execution.task_operation = Some(TaskExecutionOperation::Subscription);
        Ok(execution)
    }

    /// Records activity already admitted by the connection-owned catalog
    /// listener. This seam performs no decoding and is not exposed to callers.
    pub(crate) fn record_subscription_activity(
        &self,
        execution: &RequestExecution<T>,
        received_at: Instant,
    ) -> McpResult<bool> {
        execution.ensure_owner(&self.state)?;
        let key = execution
            .request_id
            .correlation_key()
            .map_err(|_| McpError::invalid_params("Subscription request ID is invalid"))?;
        let mut state = self.state.borrow_mut();
        if let Some(pending) = state.pending.get_mut(&key)
            && pending.frame_written
            && pending.record.execution_generation == execution.generation
        {
            return Self::record_subscription_activity_at(pending, received_at);
        }
        Ok(false)
    }

    fn record_subscription_activity_at(
        pending: &mut PendingExecution,
        observed_at: Instant,
    ) -> McpResult<bool> {
        if !matches!(
            pending.timeout_policy,
            ExecutionTimeoutPolicy::Subscription { .. }
        ) || observed_at >= pending.record.idle_deadline
            || observed_at >= pending.record.absolute_deadline
        {
            return Ok(false);
        }
        let next_idle = observed_at
            .checked_add(pending.timeout_policy.idle_timeout())
            .ok_or_else(|| {
                McpError::internal_error("Subscription idle deadline exceeds the clock range")
            })?;
        pending.record.idle_deadline = next_idle.min(pending.record.absolute_deadline);
        Ok(true)
    }

    /// Drives exactly one peer frame through the correlation registry.
    ///
    /// A malformed or closed transport fails all known owners with the same
    /// typed local outcome and never sends a JSON-RPC response back to the
    /// peer. Notifications are retained separately and never consume a final
    /// response slot.
    pub fn drive(&self, cx: &Cx) -> McpResult<()> {
        self.drive_for_owner(&ExecutionTurn::new(cx), None)
    }

    fn drive_for_owner(
        &self,
        cx: &ExecutionTurn<'_>,
        waiting_owner: Option<(&RequestId, u64)>,
    ) -> McpResult<()> {
        let mut state = self.state.borrow_mut();
        // Refuse mixed ingress before maintenance can perform transport
        // effects, but do not claim an unowned reader for a stale waiter or
        // an execution whose terminal is already available without a read.
        if state.ingress_owner == IngressOwner::ExternalDriver {
            return Err(McpError::invalid_request(
                "Client request executor is driven by external admitted frames",
            ));
        }
        self.prepare_drive_locked(cx, &mut state, None)?;
        if waiting_owner.is_some_and(|(request_id, generation)| {
            state
                .completed
                .contains_key(&(request_id.clone(), generation))
        }) {
            // Expiry may have just elected this waiter's outcome while a
            // sibling remains live. No further peer read belongs to this wait.
            return Ok(());
        }
        if let Some((request_id, generation)) = waiting_owner {
            let key = request_id.correlation_key().map_err(|_| {
                McpError::invalid_params("Request execution owns an invalid JSON-RPC request ID")
            })?;
            if state
                .pending
                .get(&key)
                .is_none_or(|pending| pending.record.execution_generation != generation)
            {
                // The handle may have lost its terminal receipt while another
                // thread reused the wire ID. Neither a new read nor local
                // cancellation below belongs to that replacement execution.
                return Err(McpError::internal_error(
                    "Request execution terminal result expired before it was consumed",
                ));
            }
        }
        // Flush before the final read checkpoint. A rejection can spend the
        // last poll, in which case only this caller may lose its wait.
        let flush = self.finish_control_turn_locked(cx, &mut state);
        // Maintenance may consume the last poll while deferring a control.
        // A stopped caller cannot read past it or poison unrelated waiters.
        if cx.checkpoint().is_err() {
            if let Some((request_id, _)) = waiting_owner {
                self.cancel_pending_locked(
                    cx,
                    &mut state,
                    request_id,
                    ExecutionTerminalReason::CallerCancelled,
                )?;
            }
            return Err(McpError::request_cancelled());
        }
        flush?;
        // The mode election belongs to this admitted read, not to an
        // observation that returned above without touching the transport.
        self.claim_ingress_owner_locked(&mut state, IngressOwner::SelfReader)?;
        let received = match state.receive_frame {
            Some(receive_frame) => {
                receive_frame(&mut state.transport, cx).map(InboundMessage::Frame)
            }
            None => state.transport.recv(cx).map(InboundMessage::Typed),
        };
        // An arbitrary synchronous Transport may block inside recv. This
        // check cannot preempt that call, but a late frame or read failure
        // must never replace a deadline that elapsed while it was blocked.
        // Drop cannot acquire this lock during recv either. Reconcile its
        // flag before a final can be retained for a waiter that no longer
        // exists. Keep the tombstones admitted at the start of the read.
        let received_at = Instant::now();
        for control in self.select_stopped_controls_locked(&mut state, received_at)? {
            self.send_cancellation_control_locked(cx, &mut state, control)?;
        }
        let message = match received {
            Ok(message) => message,
            Err(TransportError::Cancelled) if cx.cx.checkpoint().is_err() => {
                // A request-owned receive can stop without closing the
                // transport. Memory ingress, for example, leaves queued
                // frames untouched when its caller is cancelled. Retire only
                // this waiter, just as in the pre-read checkpoint above;
                // another live context can service the deferred control and
                // the sibling responses. If a byte-stream transport latched
                // itself closed after consuming a partial frame, its next
                // operation still reports that real connection failure.
                if let Some((request_id, _)) = waiting_owner {
                    self.cancel_pending_locked(
                        cx,
                        &mut state,
                        request_id,
                        ExecutionTerminalReason::CallerCancelled,
                    )?;
                }
                return Err(McpError::request_cancelled());
            }
            Err(error) => {
                let error = transport_error_to_mcp(error);
                state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
                return Err(error);
            }
        };
        self.route_inbound_message_locked(cx, &mut state, message, received_at)
    }

    /// Drives one source-preserving peer frame through the correlation registry.
    ///
    /// The frame is admitted by the sole negotiated transport reader before it
    /// reaches this executor. Successful JSON-RPC responses retain the exact
    /// `result` member source from that same frame; it is never reconstructed
    /// from the typed value. Requests and notifications follow the identical
    /// cancellation, reverse-request, and request-owned progress routes used
    /// by [`Self::drive`].
    ///
    /// This method performs no transport read. A negotiated client can retain
    /// its one reader and pass each admitted frame here without creating a
    /// competing response path.
    pub fn drive_frame(&self, cx: &Cx, frame: ReceivedTransportFrame) -> McpResult<()> {
        // As with drive(), a successfully routed response can elect a
        // connection failure delivered through the pending owners.
        self.drive_frame_observed(cx, frame, None).map(|_| ())
    }

    // Only the connection's elected reader can supply an earlier observation.
    // Replaying an owned frame through the public API must use the local clock.
    // On successful routing, report any connection failure selected by this
    // frame while still holding the lock. Readers sharing the transport with
    // another registry need to retire those waiters in the same turn.
    pub(super) fn drive_frame_observed(
        &self,
        cx: &Cx,
        frame: ReceivedTransportFrame,
        received_at: Option<Instant>,
    ) -> McpResult<Option<McpError>> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        let mut state = self.state.borrow_mut();
        self.claim_ingress_owner_locked(&mut state, IngressOwner::ExternalDriver)?;
        let received_at = self.prepare_drive_locked(cx, &mut state, received_at)?;
        // A fresh peer request may itself need a reply slot. Give earlier
        // replies one turn first so recovered capacity can prevent overflow.
        // Route admitted responses and notifications before servicing writes.
        let retry_rejections =
            !state.has_external_writer() && !state.deferred_rejections.is_empty();
        let peer_request = matches!(
            frame.message(),
            JsonRpcMessage::Request(request) if !request.is_notification()
        );
        if retry_rejections && peer_request {
            self.service_deferred_rejections_locked(cx, &mut state, true)?;
        }
        let inbound = InboundMessage::Frame(frame);
        let routed = self.route_inbound_message_locked(cx, &mut state, inbound, received_at);
        state.finish_external_frame();
        routed?;
        if retry_rejections && !peer_request {
            self.service_deferred_rejections_locked(cx, &mut state, true)?;
        }
        Ok(state.terminal_error.get().cloned())
    }

    fn claim_ingress_owner_locked(
        &self,
        state: &mut ExecutorState<T>,
        requested_owner: IngressOwner,
    ) -> McpResult<()> {
        match state.ingress_owner {
            IngressOwner::Unclaimed => {
                state.ingress_owner = requested_owner;
                Ok(())
            }
            owner if owner == requested_owner => Ok(()),
            IngressOwner::SelfReader => Err(McpError::invalid_request(
                "Client request executor already owns transport ingress",
            )),
            IngressOwner::ExternalDriver => Err(McpError::invalid_request(
                "Client request executor is driven by external admitted frames",
            )),
        }
    }

    fn prepare_drive_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        received_at: Option<Instant>,
    ) -> McpResult<Instant> {
        // Use one observation for expiry and for any idle renewal. Time spent
        // routing the frame cannot extend a timer or erase on-time activity.
        let observed_at = self.service_pending_locked(cx, state, received_at)?;
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        Ok(observed_at)
    }

    fn route_inbound_message_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        inbound: InboundMessage,
        received_at: Instant,
    ) -> McpResult<()> {
        let (message, frame) = match &inbound {
            InboundMessage::Typed(message) => (message, None),
            InboundMessage::Frame(frame) => (frame.message(), Some(frame)),
        };
        if message.validate().is_err() {
            let error = McpError::invalid_request("Peer sent an invalid JSON-RPC message");
            state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
            return Err(error);
        }

        // Route notifications while the source is still borrowed. In particular,
        // a large Task event must pass owner selection and byte reservation
        // before the subscription decoder retains a second representation.
        if let JsonRpcMessage::Request(request) = message {
            if self.route_cancellation_notification_locked(cx, state, request)? {
                return Ok(());
            }
            if request.is_notification() {
                // A synchronous read holds the lock across recv. Reclaim
                // results abandoned during that read before charging the
                // new event against a shared stream or Tasks byte limit.
                if state.ingress_owner == IngressOwner::SelfReader {
                    state.prune_retained_terminals(received_at);
                }
                #[cfg(feature = "tasks")]
                if self.route_task_subscription_notification_locked(
                    cx,
                    state,
                    request,
                    frame.map(ReceivedTransportFrame::source),
                    received_at,
                )? {
                    return Ok(());
                }
                if self.route_stream_notification_locked(
                    state,
                    request,
                    frame.and_then(ReceivedTransportFrame::raw_params),
                    received_at,
                )? {
                    return Ok(());
                }
            }
        }

        let raw_result = frame
            .and_then(ReceivedTransportFrame::raw_result)
            .map(|source| ResultSource::Frame(source.to_owned()));
        let message = match inbound {
            InboundMessage::Typed(message) => message,
            InboundMessage::Frame(frame) => frame.into_message(),
        };
        match message {
            JsonRpcMessage::Response(response) => {
                self.route_response_with_raw_result_locked(
                    state,
                    response,
                    raw_result,
                    received_at,
                )?;
            }
            JsonRpcMessage::Request(request) if request.is_notification() => {
                if !state.retain_notification(request) {
                    let error = McpError::internal_error("Client peer-activity queue is full");
                    state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
                    return Err(error);
                }
            }
            JsonRpcMessage::Request(request) => {
                if !server_request_is_admitted(state.result_peer_era, &request) {
                    self.reject_reverse_request_locked(cx, state, request)?;
                } else if !legacy_reverse_request_params_are_admitted(
                    state.result_peer_era,
                    &request,
                ) {
                    self.reject_reverse_request_with_error_locked(
                        cx,
                        state,
                        request,
                        McpError::invalid_params(
                            "Peer reverse request parameters are not exact MCP 2024-11-05",
                        ),
                    )?;
                } else if let Err(error) = state.retain_reverse_request(request) {
                    state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Routes one already-admitted final response while retaining its exact
    /// result-member source for request-owned decoding.
    ///
    /// This is the exact-source ingress companion to [`Self::drive`]. The
    /// typed transport path does not fabricate a source after decoding; a raw
    /// transport admission supplies the peer's original result source here.
    pub fn route_response_with_raw_result(
        &self,
        cx: &Cx,
        response: JsonRpcResponse,
        raw_result: Option<String>,
    ) -> McpResult<()> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        let mut state = self.state.borrow_mut();
        let received_at = self.service_pending_locked(cx, &mut state, None)?;
        if state.shutdown {
            return Err(McpError::internal_error(
                "Client request executor is shut down",
            ));
        }
        if let Some(error) = state.terminal_error.get() {
            return Err(error.clone());
        }
        if response.validate().is_err() {
            let error = McpError::invalid_request("Peer sent an invalid JSON-RPC response");
            state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
            return Err(error);
        }
        self.route_response_with_raw_result_locked(
            &mut state,
            response,
            raw_result.map(ResultSource::Supplied),
            received_at,
        )?;
        Ok(())
    }

    /// Waits for one execution's exact final response while routing peer
    /// traffic for every other live execution.
    /// The caller's finite poll quota spans the entire wait, including
    /// unrelated frames and nested maintenance; it is not reset per frame.
    /// Taking a response here discards any unread request events. Use the
    /// stream or Tasks waiter to collect events with their final response.
    pub fn wait(&self, cx: &Cx, execution: &mut RequestExecution<T>) -> McpResult<JsonRpcResponse> {
        Ok(self.wait_for_terminal(cx, execution)?.outcome?.response)
    }

    /// Takes an already-routed final response without reading the transport.
    ///
    /// A connection-owned ingress driver uses this for request-owned handles:
    /// it alone admits frames through [`Self::drive_frame`], while callers
    /// observe their own completed execution without accidentally claiming a
    /// second transport reader. The returned response retains the normal
    /// JSON-RPC error envelope; use [`Self::wait`] when self-reader mode is
    /// intentionally selected instead. Drain any needed events before taking
    /// the response, which releases the request's remaining queues.
    pub fn try_take_response(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<Option<JsonRpcResponse>> {
        execution.ensure_owner(&self.state)?;
        let Some(terminal) = execution.take_terminal_outcome()? else {
            return Ok(None);
        };
        Ok(Some(terminal.outcome?.response))
    }

    /// Takes one already-routed final response with its exact admitted result
    /// source, without reading the transport.
    ///
    /// This is the source-preserving companion to [`Self::try_take_response`]
    /// for a negotiated connection whose Client owns transport ingress.
    pub fn try_take_response_with_raw_result(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<Option<(JsonRpcResponse, Option<String>)>> {
        self.try_take_response_with_raw_result_and_stream(execution)
            .map(|opt| opt.map(|(resp, raw, _stream)| (resp, raw)))
    }

    /// Takes one already-routed final response with its exact admitted result
    /// source and request-owned stream notifications, without reading the transport.
    pub fn try_take_response_with_raw_result_and_stream(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<Option<(JsonRpcResponse, Option<String>, Vec<JsonRpcRequest>)>> {
        Ok(self
            .try_take_received_response(execution)?
            .map(|(response, source, stream, _)| (response, source, stream)))
    }

    /// Takes the same terminal outcome and its original ingress time together,
    /// so delayed consumers cannot restart cache freshness at dequeue.
    pub(super) fn try_take_received_response(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<
        Option<(
            JsonRpcResponse,
            Option<String>,
            Vec<JsonRpcRequest>,
            Instant,
        )>,
    > {
        execution.ensure_owner(&self.state)?;
        let Some(terminal) = execution.take_terminal_outcome()? else {
            return Ok(None);
        };
        let response = terminal.outcome?;
        Ok(Some((
            response.response,
            response.raw_result,
            terminal.stream,
            response.received_at,
        )))
    }

    /// Waits for a final response and returns preceding request-owned progress.
    ///
    /// The returned stream preserves peer arrival order and is drained exactly
    /// once with the terminal outcome, so a caller cannot accidentally reuse
    /// stale progress after consuming the final response.
    pub fn wait_with_stream(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<(JsonRpcResponse, Vec<JsonRpcRequest>)> {
        let terminal = self.wait_for_terminal(cx, execution)?;
        Ok((terminal.outcome?.response, terminal.stream))
    }

    /// Waits for a final response and returns its exact admitted result source.
    ///
    /// The source is absent for a JSON-RPC error response and for typed
    /// transport ingress that could not retain raw JSON.
    pub fn wait_with_raw_result(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<(JsonRpcResponse, Option<String>)> {
        let response = self.wait_for_terminal(cx, execution)?.outcome?;
        Ok((response.response, response.raw_result))
    }

    /// Waits for and decodes a final MCP result envelope.
    ///
    /// JSON-RPC errors become their local [`McpError`] equivalent. Successful
    /// result envelopes are decoded through the negotiated peer era, retaining
    /// inert unknown members and exact JSON-number lexemes.
    pub fn wait_decoded(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<(DecodedResult, Option<ResultPeerDiagnostic>)> {
        let response = self.wait_for_terminal(cx, execution)?.outcome?;
        (*response).into_decoded()
    }

    /// Waits for a decoded final result and all preceding request-owned progress.
    pub fn wait_decoded_with_stream(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<(
        DecodedResult,
        Option<ResultPeerDiagnostic>,
        Vec<JsonRpcRequest>,
    )> {
        let terminal = self.wait_for_terminal(cx, execution)?;
        let (decoded, diagnostic) = (*terminal.outcome?).into_decoded()?;
        Ok((decoded, diagnostic, terminal.stream))
    }

    #[cfg(feature = "tasks")]
    pub fn wait_task_tool_call(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<fastmcp_protocol::CreateTaskResult> {
        self.require_modern_tasks_era()?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::ToolCall)
        })?;
        let core_request = self.decode_final_core_request_from_execution(execution)?;
        let response = self.wait_for_terminal(cx, execution)?.outcome?;
        let reply = response.into_task_success()?;
        let result_source = reply.raw_result.as_deref().ok_or_else(|| {
            McpError::invalid_request("Peer tools/call Task result lost its admitted result source")
        })?;
        match core_request.decode_response_result(&reply.response, result_source) {
            Ok(CoreResult::Final(FinalCoreResult::ToolsCallTask { result })) => Ok(result),
            Ok(_) | Err(_) => Err(McpError::invalid_request(
                "Peer tools/call result is not a final Tasks creation result",
            )),
        }
    }

    #[cfg(feature = "tasks")]
    pub fn wait_tasks_get(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<GetTaskResult> {
        self.require_modern_tasks_era()?;
        let expected = execution.task_id_for(|operation| match operation {
            TaskExecutionOperation::Get(task_id) => Some(task_id),
            TaskExecutionOperation::ToolCall
            | TaskExecutionOperation::Update
            | TaskExecutionOperation::Cancel
            | TaskExecutionOperation::Subscription => None,
        })?;
        let response = self.wait_for_terminal(cx, execution)?.outcome?;
        let result = response.decode_task_result::<GetTaskResult>("tasks/get")?;
        if result.task.base().task_id != expected {
            return Err(McpError::invalid_request(
                "tasks/get response taskId does not match its request",
            ));
        }
        Ok(result)
    }

    #[cfg(feature = "tasks")]
    pub fn wait_tasks_update(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<UpdateTaskResult> {
        self.require_modern_tasks_era()?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Update)
        })?;
        let response = self.wait_for_terminal(cx, execution)?.outcome?;
        response.decode_task_result("tasks/update")
    }

    #[cfg(feature = "tasks")]
    pub fn wait_tasks_cancel(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<CancelTaskResult> {
        self.require_modern_tasks_era()?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Cancel)
        })?;
        let response = self.wait_for_terminal(cx, execution)?.outcome?;
        response.decode_task_result("tasks/cancel")
    }

    /// Drains unread updates for this generation. After a successful response,
    /// unread updates remain available until result consumption or expiry.
    #[cfg(feature = "tasks")]
    pub fn take_tasks_subscription_notifications(
        &self,
        execution: &RequestExecution<T>,
    ) -> McpResult<Vec<TaskStatusNotification>> {
        execution.ensure_owner(&self.state)?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Subscription)
        })?;
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(execution);
        let subscription = state
            .task_subscriptions
            .get_mut(&key)
            .ok_or_else(|| McpError::invalid_request("Tasks subscription is no longer active"))?;
        Ok(subscription.take_notifications())
    }

    /// Returns the exact filter acknowledged for one live Tasks subscription.
    ///
    /// The caller may poll this without reading transport ingress.  This keeps
    /// the acknowledgement observable before the terminal response while the
    /// connection-owned driver remains the sole reader.
    #[cfg(feature = "tasks")]
    pub fn tasks_subscription_acknowledgement(
        &self,
        execution: &RequestExecution<T>,
    ) -> McpResult<Option<SubscriptionFilter>> {
        execution.ensure_owner(&self.state)?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Subscription)
        })?;
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(execution);
        let subscription = state
            .task_subscriptions
            .get(&key)
            .ok_or_else(|| McpError::invalid_request("Tasks subscription is no longer active"))?;
        Ok(subscription.accepted_filter.clone())
    }

    /// Deliver one event from the owner's bounded queue. A sibling can drive
    /// ingress between polls, so unread events must keep their reservations.
    #[cfg(feature = "tasks")]
    pub(super) fn try_take_task_subscription_event(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<Option<StdioTaskSubscriptionEvent>> {
        execution.ensure_owner(&self.state)?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Subscription)
        })?;
        {
            let mut state = self.state.borrow_mut();
            let key = state.prepare_event_read(execution);
            if let Some(subscription) = state.task_subscriptions.get_mut(&key) {
                let event = subscription.pop_event();
                if event.is_some() || !state.completed.contains_key(&key) {
                    return Ok(event);
                }
                // Only an acknowledged peer teardown retains a failed queue.
                // Consume that receipt under the same lock as the last poll.
                if state.terminal_records.get(&key).is_some_and(|record| {
                    record.terminal_reason == ExecutionTerminalReason::PeerSubscriptionTeardown
                }) {
                    state.release_terminal(&key);
                    execution.completed = true;
                    return Ok(Some(StdioTaskSubscriptionEvent::Terminal));
                }
            }
        }
        // Preserve ordinary failures, expiry, and validation of real results.
        self.try_take_tasks_subscription_terminal(execution)
            .map(|filter| filter.map(|_| StdioTaskSubscriptionEvent::Terminal))
    }

    /// Takes a terminal Tasks subscription response after its ingress was
    /// already routed by the connection owner.
    ///
    /// This deliberately never reads the transport.  It is the incremental
    /// companion to [`Self::wait_tasks_subscription`] for stdio relays that
    /// must forward notifications as they arrive. Drain notifications before
    /// taking the terminal. Any unread notifications are released with it.
    #[cfg(feature = "tasks")]
    pub fn try_take_tasks_subscription_terminal(
        &self,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<Option<SubscriptionFilter>> {
        execution.ensure_owner(&self.state)?;
        self.require_modern_tasks_era()?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Subscription)
        })?;
        let core_request = self.decode_final_core_request_from_execution(execution)?;
        let Some(terminal) = execution.take_terminal_outcome()? else {
            return Ok(None);
        };
        let (filter, _) = terminal.into_task_subscription(&core_request)?;
        Ok(Some(filter))
    }

    /// Returns the accepted filter and notifications still queued at completion.
    /// A refused read leaves the listener intact if no terminal was consumed.
    #[cfg(feature = "tasks")]
    pub fn wait_tasks_subscription(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<(SubscriptionFilter, Vec<TaskStatusNotification>)> {
        execution.ensure_owner(&self.state)?;
        self.require_modern_tasks_era()?;
        execution.ensure_task_operation(|operation| {
            matches!(operation, TaskExecutionOperation::Subscription)
        })?;
        let core_request = self.decode_final_core_request_from_execution(execution)?;
        let terminal = self.wait_for_terminal(cx, execution)?;
        let (accepted_filter, notifications) = terminal.into_task_subscription(&core_request)?;
        Ok((
            accepted_filter,
            notifications
                .into_iter()
                .map(|retained| retained.notification)
                .collect(),
        ))
    }

    /// Returns whether a notification could belong to an active or retired
    /// Tasks subscription. The caller must still route the frame through
    /// [`Self::drive_frame`], which validates the exact subscription ID,
    /// acknowledgement order, and task filter.
    #[cfg(feature = "tasks")]
    pub fn owns_task_subscription_notification(&self, notification: &JsonRpcRequest) -> bool {
        if notification.id.is_some() {
            return false;
        }
        let state = self.state.borrow();
        let task_event = notification.method == TASK_STATUS_NOTIFICATION;
        // Keep unrelated status traffic on the shared executor queue while
        // listeners are present. Only the locked router can admit an update.
        if task_event && !state.task_subscriptions.is_empty() {
            return true;
        }
        if !task_event && notification.method != NOTIFICATIONS_SUBSCRIPTIONS_ACKNOWLEDGED {
            return false;
        }
        let Some(key) = notification.params.as_ref().and_then(subscription_event_key) else {
            return false;
        };
        // Catalog acknowledgements keep their own decoder even after retirement.
        if let Some(kind) = state.retired_subscription(&key) {
            return task_event || kind == SubscriptionKind::Tasks;
        }
        state.routable_task_subscription(&key).is_some()
    }

    /// Returns snapshots of every active request correlation.
    #[must_use]
    pub fn pending_records(&self) -> Vec<PendingRequestRecord> {
        self.state
            .borrow()
            .pending
            .values()
            .map(|pending| pending.record.clone())
            .collect()
    }

    /// Removes and returns retained peer notifications in arrival order.
    /// Draining releases this queue's 1,024-message and 16 MiB serialized
    /// JSON budget independently of unmatched replies and request streams.
    pub fn take_notifications(&self) -> Vec<JsonRpcRequest> {
        self.state
            .borrow_mut()
            .notifications
            .drain()
            .map(|event| event.request)
            .collect()
    }

    /// Removes and returns exact-legacy peer requests that require a client response.
    ///
    /// Each returned request retains its own response capability and
    /// cancellation handle. Pass the same value to
    /// [`Self::respond_to_reverse_request`] so an old callback cannot respond
    /// to a later peer request that reuses its JSON-RPC ID. Outstanding handles
    /// remain charged against the reverse-request capacity after dequeue.
    /// Dropping the last clone cancels its local ownership; the next executor
    /// turn reclaims the abandoned slot without sending a fabricated result.
    pub fn take_reverse_requests(&self) -> Vec<ReverseRequest> {
        self.state.borrow_mut().reverse_requests.drain(..).collect()
    }

    /// Sends one final result for an exact-legacy peer-authored reverse request.
    ///
    /// If the executor refuses a stopped caller before entering the transport,
    /// the same live request can still be answered with a fresh context.
    pub fn respond_to_reverse_request(
        &self,
        cx: &Cx,
        request: &ReverseRequest,
        result: Value,
    ) -> McpResult<()> {
        let mut state = self.state.borrow_mut();
        if state.shutdown {
            return Err(McpError::internal_error(
                "Client request executor is shut down",
            ));
        }
        if state.terminal_error.get().is_some() {
            return Err(McpError::internal_error(
                "Client request executor connection is no longer usable",
            ));
        }
        let request_id = request.request_id();
        let key = request_id.correlation_key().map_err(|_| {
            McpError::invalid_request("Client reverse response has an invalid JSON-RPC request ID")
        })?;
        let Some(active) = state.pending_reverse_requests.get(&key) else {
            return Err(McpError::invalid_request(
                "Client reverse response does not own a live peer request ID",
            ));
        };
        if !Weak::ptr_eq(&active.owner, &Arc::downgrade(&request.owner))
            || !active
                .cancellation
                .belongs_to_same_request(&request.cancellation)
            || !active.request_id.correlates_with(request_id)
            || !request.cancellation.is_open()
        {
            return Err(McpError::invalid_request(
                "Client reverse response does not own a live peer request ID",
            ));
        }
        let owned_request_id = active.request_id.clone();
        let turn = ExecutionTurn::new(cx);
        if !state.has_external_writer() {
            // Validate the reverse capability first. A live reply shares
            // egress with ordinary requests and must not overtake their
            // cancellation controls, including drops missed under contention.
            self.service_pending_locked(&turn, &mut state, None)?;
            self.finish_control_turn_locked(&turn, &mut state)?;
        }
        // A custom transport may never checkpoint the caller itself.
        turn.checkpoint()?;
        state
            .transport
            .send_with_commit_status(
                cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(
                    owned_request_id.clone(),
                    result,
                )),
            )
            .map_err(|error| self.handle_application_send_error_locked(cx, &mut state, error))?;
        request.cancellation.record_response_sent();
        let removed = state.pending_reverse_requests.remove(&key);
        debug_assert!(removed.is_some());
        state
            .reverse_requests
            .retain(|request| !request.request_id().correlates_with(&owned_request_id));
        Ok(())
    }

    /// Removes and returns bounded, typed local cancellation indications.
    pub fn take_cancellation_events(&self) -> Vec<CancellationRequested> {
        self.state
            .borrow_mut()
            .cancellation_events
            .drain(..)
            .collect()
    }

    /// Returns terminal receipts retained for unconsumed request executions.
    #[must_use]
    pub fn terminal_records(&self) -> Vec<ExecutionTerminalRecord> {
        let mut state = self.state.borrow_mut();
        state.prune_retained_terminals(Instant::now());
        state.terminal_records.values().cloned().collect()
    }

    /// Selects explicit caller cancellation for one live execution.
    ///
    /// Before a direct write, already-stopped siblings keep their own
    /// outcomes. Their controls wait for the next service turn.
    ///
    /// If `cx` has stopped, the local terminal is selected immediately and its
    /// bounded control frame is queued without attempting I/O through that
    /// context. The connection owner must service the executor with its live
    /// context through [`Self::poll_timeouts_at`], [`Self::drive`], another
    /// execution, or [`Self::shutdown`]. That turn sends the control before any
    /// new application frame or peer read. A proven pre-commit cancellation
    /// or atomic full-queue refusal leaves the control queued. A later live
    /// turn can retry that exact unsent message. Any uncertain write still
    /// fails the connection, even if it reports cancellation or `WouldBlock`.
    pub fn cancel(&self, cx: &Cx, execution: &mut RequestExecution<T>) -> McpResult<()> {
        self.cancel_in_turn(&ExecutionTurn::new(cx), execution)
    }

    fn cancel_in_turn(
        &self,
        cx: &ExecutionTurn<'_>,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<()> {
        execution.ensure_owner(&self.state)?;
        let mut state = self.state.borrow_mut();
        let key = execution.request_id.correlation_key().map_err(|_| {
            McpError::invalid_params("Request execution owns an invalid JSON-RPC request ID")
        })?;
        if state
            .pending
            .get(&key)
            .is_none_or(|pending| pending.record.execution_generation != execution.generation)
        {
            // A retained handle is authority for one generation, not for
            // every future use of its wire ID. Treat a retired generation
            // like an already-elected terminal: no new control or mutation.
            return Ok(());
        }
        let selected = self.select_pending_cancellation_locked(
            &mut state,
            &execution.request_id,
            ExecutionTerminalReason::CallerCancelled,
            true,
        )?;
        let Some(control) = selected else {
            return Ok(());
        };
        if !Self::admit_cancellation_write(cx, &state) {
            return state.defer_cancellation(control);
        }
        // Explicit cancellation bypasses ordinary service. A fatal write
        // retires every remaining owner, so select already-due stops first.
        // Only the requested control may spend this caller's write budget.
        let siblings = self.select_stopped_controls_locked(&mut state, Instant::now())?;
        self.send_admitted_cancellation_locked(cx, &mut state, control)?;
        for sibling in siblings {
            state.defer_cancellation(sibling)?;
        }
        Ok(())
    }

    /// Accepts a peer subscription teardown for one request-owned execution.
    ///
    /// The peer's raw reason is intentionally not retained. Callers invoke
    /// this only after their subscription policy accepts the teardown frame.
    pub fn accept_subscription_teardown(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<()> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        execution.ensure_owner(&self.state)?;
        let mut state = self.state.borrow_mut();
        let key = execution.request_id.correlation_key().map_err(|_| {
            McpError::invalid_params("Request execution owns an invalid JSON-RPC request ID")
        })?;
        let is_active_modern_subscription = state.result_peer_era == ResultPeerEra::Modern
            && state.routable_request(&key).is_some_and(|pending| {
                pending.record.execution_generation == execution.generation
                    && pending.subscription.is_some()
            });
        if !is_active_modern_subscription {
            return Err(McpError::invalid_request(
                "Peer cancellation is only valid for an active modern subscriptions/listen request",
            ));
        }
        self.cancel_pending_without_notification_locked(
            cx,
            &mut state,
            &execution.request_id,
            ExecutionTerminalReason::PeerSubscriptionTeardown,
        )
    }

    /// Refuses malformed or over-budget traffic for one live subscription.
    /// Retirement uses the normal cancellation/tombstone path; a previously
    /// elected response, cancellation, or deadline always wins instead.
    pub(crate) fn fail_subscription(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
        error: McpError,
    ) -> McpResult<()> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        execution.ensure_owner(&self.state)?;
        let mut state = self.state.borrow_mut();
        self.fail_subscription_locked(
            cx,
            &mut state,
            &(execution.request_id.clone(), execution.generation),
            error,
        )
    }

    fn fail_subscription_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        owner: &(RequestId, u64),
        error: McpError,
    ) -> McpResult<()> {
        let key = owner.0.correlation_key().map_err(|_| {
            McpError::invalid_params("Subscription execution has an invalid request ID")
        })?;
        if state.routable_request(&key).is_none_or(|pending| {
            pending.record.execution_generation != owner.1 || pending.subscription.is_none()
        }) {
            return Ok(());
        }
        // The listener owns the protocol error even if the cleanup write
        // fails the connection. Publish it before any fallible transport I/O.
        let control = self.select_pending_cancellation_locked(
            state,
            &owner.0,
            ExecutionTerminalReason::PeerProtocol,
            true,
        )?;
        if let Some(outcome) = state.completed.get_mut(owner) {
            *outcome = Err(error);
        }
        if let Some(record) = state.terminal_records.get_mut(owner) {
            record.terminal_state = ExecutionTerminalState::Failed;
        }
        if let Some(control) = control {
            self.send_cancellation_control_locked(cx, state, control)?;
        }
        Ok(())
    }

    /// Expires committed request deadlines at a runtime-supplied monotonic instant.
    ///
    /// Also observes each pending execution's original caller, using that
    /// context's own clock and cancellation-mask semantics. `cx` authorizes
    /// only this service turn's transport effects; it never replaces a
    /// request's originating lifetime or revives an elected terminal.
    /// The connection owner may also use this non-reading service turn with a
    /// live context to flush controls queued by dropped or cancelled request
    /// owners and peer rejections refused by a full queue. A stopped context
    /// preserves those controls for later service.
    pub fn poll_timeouts_at(&self, cx: &Cx, observed_at: Instant) -> McpResult<()> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        let mut state = self.state.borrow_mut();
        self.service_pending_locked(cx, &mut state, Some(observed_at))?;
        self.service_deferred_rejections_locked(cx, &mut state, true)
    }

    /// Returns the earliest live request deadline for an external ingress
    /// driver. It does not mutate correlation state or read the transport.
    pub(crate) fn next_pending_deadline(&self) -> Option<Instant> {
        self.state
            .borrow()
            .pending
            .values()
            .filter(|pending| pending.record.send_committed)
            .fold(None, |earliest, pending| {
                let deadline = pending
                    .record
                    .idle_deadline
                    .min(pending.record.absolute_deadline);
                Some(earliest.map_or(deadline, |earliest| earliest.min(deadline)))
            })
    }

    /// Releases every request owner after the connection's sole ingress driver
    /// has selected a terminal transport or protocol failure. The driver owns
    /// transport teardown; this only publishes the same terminal outcome to
    /// request-owned handles.
    pub(crate) fn fail_connection(&self, error: McpError) {
        self.state
            .borrow_mut()
            .fail_all(error, ExecutionTerminalReason::ConnectionLost);
    }

    /// Retires waiters when the connection owner deliberately stops service.
    ///
    /// The owner retains transport cleanup authority. This performs no I/O and
    /// preserves the existing connection-lost waiter/error contract, while
    /// distinguishing intentional teardown in operational observations. A
    /// previously elected real failure remains a failure after this call.
    pub(crate) fn stop_connection(&self, error: McpError) {
        self.state.borrow_mut().finish_all(
            error,
            ExecutionTerminalReason::ConnectionLost,
            ExecutorTerminalDisposition::OwnerStopped,
        );
    }

    /// Lets the owning client publish an executor-selected failure before
    /// admitting another request or allocating its next correlation ID.
    pub(crate) fn terminal_error(&self) -> Option<McpError> {
        self.state.terminal_error.get().cloned()
    }

    #[cfg(unix)]
    pub(crate) fn enable_stdio_supervision(&self, generation: u64) {
        let mut state = self.state.borrow_mut();
        debug_assert!(
            state.pending.is_empty()
                || (state.pending.len() == 1
                    && state.pending.values().all(|pending| {
                        pending.method == "subscriptions/listen"
                            && matches!(
                                pending.timeout_policy,
                                ExecutionTimeoutPolicy::Subscription { .. }
                            )
                    }))
        );
        debug_assert!(state.terminal_error.get().is_none());
        // Supervised stdio supports Modern, Legacy, and Auto-fallback connections.
        state.stdio_supervision_generation = Some(generation);
    }

    #[cfg(unix)]
    pub(crate) fn stdio_send_disconnect(
        &self,
    ) -> Option<crate::stdio_restart::StdioSendDisconnect> {
        let state = self.state.borrow();
        if state.shutdown {
            None
        } else {
            state.stdio_send_disconnect
        }
    }

    /// Cancels live owners, releases their waiters, and closes the transport.
    ///
    /// Cleanup runs once across all executor clones. Later calls return the
    /// original cleanup result without retrying transport writes or close.
    pub fn shutdown(&self, cx: &Cx) -> McpResult<()> {
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        let mut state = self.state.borrow_mut();
        if state.shutdown {
            return state.shutdown_error.clone().map_or(Ok(()), Err);
        }
        // Preserve stops already due at shutdown entry. Time spent tearing
        // down the connection is outside the response-wait budget.
        let mut cleanup_error = self
            .service_pending_locked(cx, &mut state, Some(Instant::now()))
            .and_then(|_| self.finish_control_turn_locked(cx, &mut state))
            .err();
        state.shutdown = true;
        let request_ids = state
            .pending
            .values()
            .map(|pending| pending.record.request_id.clone())
            .collect::<Vec<_>>();
        for request_id in request_ids {
            if let Err(error) = self.cancel_pending_locked(
                cx,
                &mut state,
                &request_id,
                ExecutionTerminalReason::Shutdown,
            ) {
                cleanup_error.get_or_insert(error);
            }
        }
        // No later turn can deliver a control refused during shutdown.
        if !state.has_external_writer() && !state.deferred_cancellations.is_empty() {
            cleanup_error.get_or_insert_with(|| {
                McpError::internal_error("Client shutdown left an unsent cancellation")
            });
        }
        state.cancel_reverse_requests();
        if let Err(error) = state.transport.close(cx) {
            let error = transport_error_to_mcp(error);
            state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
            cleanup_error.get_or_insert(error);
        }
        // A stopped cleanup context can leave cancellation controls deferred.
        // Their owners are already terminal and the transport has had its one
        // close attempt; no later maintenance turn may write those controls.
        state.deferred_cancellations.clear();
        state.deferred_rejections.clear();
        state.shutdown_error = cleanup_error;
        state
            .terminal_error
            .get_or_init(|| McpError::internal_error("Client request executor is shut down"));
        state.shutdown_error.clone().map_or(Ok(()), Err)
    }

    /// Removes and returns unmatched final responses in arrival order.
    ///
    /// Drains only buffered diagnostics, without reading the transport. These
    /// can include unknown IDs and duplicates of completed requests. Late
    /// responses to cancelled requests are discarded while their tombstones
    /// remain active. Draining releases this queue's 1,024-message and 16 MiB
    /// serialized JSON budget. Treat returned peer payloads as sensitive.
    pub fn take_uncorrelated_responses(&self) -> Vec<JsonRpcResponse> {
        self.state.borrow_mut().uncorrelated_responses.take()
    }

    fn handle_application_send_error_locked(
        &self,
        cx: &Cx,
        state: &mut ExecutorState<T>,
        error: TransportSendError,
    ) -> McpError {
        // A caller can correct a rejected payload and submit it again, even
        // for a legacy reverse reply whose owner is still open.
        if retryable_send_refusal(cx, &error)
            || matches!(
                &error,
                TransportSendError::Uncertain(TransportError::Codec(_))
            )
        {
            return transport_error_to_mcp(send_failure_cause(error));
        }
        self.fail_send_locked(state, error)
    }

    fn fail_send_locked(
        &self,
        state: &mut ExecutorState<T>,
        error: TransportSendError,
    ) -> McpError {
        let transport_error = send_failure_cause(error);
        #[cfg(unix)]
        if state.terminal_error.get().is_none() {
            if let (Some(generation), Some(kind)) = (
                state.stdio_supervision_generation,
                crate::stdio_restart::StdioDisconnectKind::from_transport(&transport_error),
            ) {
                state.stdio_send_disconnect =
                    Some(crate::stdio_restart::StdioSendDisconnect { generation, kind });
                // Fail every old waiter immediately. The executor does not own
                // the child handle, so it must not invent a process exit. The
                // connection owner obtains that proof before its later cleanup.
                let error = crate::stdio_restart::StdioInterruptedRequest {
                    generation,
                    process_exit: None,
                }
                .into_error();
                state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
                return error;
            }
        }
        let error = transport_error_to_mcp(transport_error);
        state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
        error
    }

    fn reject_reverse_request_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        request: JsonRpcRequest,
    ) -> McpResult<()> {
        let error = McpError::method_not_found(&request.method);
        self.reject_reverse_request_with_error_locked(cx, state, request, error)
    }

    fn reject_reverse_request_with_error_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        request: JsonRpcRequest,
        error: McpError,
    ) -> McpResult<()> {
        let request_id = request.id.expect("reverse request has an ID");
        let response = JsonRpcResponse::error(Some(request_id), error.into());
        if let Some(codec) = &state.external_codec {
            // A valid request can fit while the error echoing its ID cannot.
            // Waiting for the external writer would never make it sendable.
            if let Err(error) = codec.encode_response(&response) {
                let error = transport_error_to_mcp(TransportError::Codec(error));
                state.fail_all(error.clone(), ExecutionTerminalReason::ConnectionLost);
                return Err(error);
            }
            return state.defer_rejection(JsonRpcMessage::Response(response));
        }
        let rejection = JsonRpcMessage::Response(response);
        if state.deferred_control_count() != 0 || cx.checkpoint().is_err() {
            return state.defer_rejection(rejection);
        }
        match state.transport.send_with_commit_status(cx, &rejection) {
            Ok(()) => Ok(()),
            Err(error) if retryable_send_refusal(cx, &error) => state.defer_rejection(rejection),
            // The peer request is consumed. Nobody can correct a fixed
            // automatic reply that the transport cannot encode.
            Err(error) => Err(self.fail_send_locked(state, error)),
        }
    }

    // Pending owners and their cancellations have already been serviced.
    // A refused head must stay ahead of application I/O.
    fn finish_control_turn_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
    ) -> McpResult<()> {
        if !state.has_external_writer() && !state.deferred_cancellations.is_empty() {
            cx.checkpoint()?;
            return Err(McpError::internal_error(
                "Client cancellation is awaiting transport capacity",
            ));
        }
        self.service_deferred_rejections_locked(cx, state, false)
    }

    fn service_deferred_rejections_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        may_defer: bool,
    ) -> McpResult<()> {
        if state.has_external_writer() || !state.deferred_cancellations.is_empty() {
            return Ok(());
        }
        while let Some(rejection) = state.deferred_rejections.front() {
            if let Err(error) = cx.checkpoint() {
                return if may_defer { Ok(()) } else { Err(error) };
            }
            match state.transport.send_with_commit_status(cx, rejection) {
                Ok(()) => {}
                Err(error) if retryable_send_refusal(cx, &error) => {
                    return if may_defer {
                        Ok(())
                    } else {
                        Err(transport_error_to_mcp(send_failure_cause(error)))
                    };
                }
                Err(error) => return Err(self.fail_send_locked(state, error)),
            }
            state.deferred_rejections.pop_front();
        }
        Ok(())
    }

    fn wait_for_terminal(
        &self,
        cx: &Cx,
        execution: &mut RequestExecution<T>,
    ) -> McpResult<TakenTerminal> {
        execution.ensure_owner(&self.state)?;
        let turn = ExecutionTurn::new(cx);
        let cx = &turn;
        loop {
            if let Some(outcome) = execution.take_terminal_outcome()? {
                return Ok(outcome);
            }
            let drive_result = if cx.checkpoint().is_err() {
                self.cancel_in_turn(cx, execution)
            } else {
                self.drive_for_owner(cx, Some((&execution.request_id, execution.generation)))
            };
            // Cancellation selects its local terminal before attempting the
            // bounded control write. Preserve that elected outcome even when
            // the subsequent write or connection cleanup fails.
            if let Some(outcome) = execution.take_terminal_outcome()? {
                return Ok(outcome);
            }
            drive_result?;
        }
    }

    fn route_response_with_raw_result_locked(
        &self,
        state: &mut ExecutorState<T>,
        response: JsonRpcResponse,
        raw_result: Option<ResultSource>,
        received_at: Instant,
    ) -> McpResult<()> {
        let Some(response_id) = response.id.clone() else {
            let error = McpError::invalid_request("Peer response omitted a request ID");
            state.fail_all(error, ExecutionTerminalReason::ConnectionLost);
            return Ok(());
        };
        let Ok(correlation_key) = response_id.correlation_key() else {
            let error = McpError::invalid_request("Peer response used an invalid request ID");
            state.fail_all(error, ExecutionTerminalReason::ConnectionLost);
            return Ok(());
        };
        let retain_late_response_diagnostic =
            state.tombstones.get(&correlation_key).map(|tombstone| {
                debug_assert!(tombstone.generation > 0);
                tombstone.retain_late_response_diagnostic
            });
        if let Some(retain_late_response_diagnostic) = retain_late_response_diagnostic {
            if retain_late_response_diagnostic && !state.retain_uncorrelated_response(response) {
                state.fail_all(
                    McpError::internal_error("Client uncorrelated-response queue is full"),
                    ExecutionTerminalReason::ConnectionLost,
                );
            }
            return Ok(());
        }
        let Some(pending) = state.routable_request(&correlation_key) else {
            if !state.retain_uncorrelated_response(response) {
                state.fail_all(
                    McpError::internal_error("Client uncorrelated-response queue is full"),
                    ExecutionTerminalReason::ConnectionLost,
                );
            }
            return Ok(());
        };
        if pending.extension_result.is_some() && response.result.is_some() && raw_result.is_none() {
            // A live extension result must retain the source admitted by this
            // connection's reader. Losing that sidecar breaks the shared
            // ingress contract; it is distinct from an intact result that
            // fails only its owner's extension discriminator or schema.
            // Keep this check after tombstone routing so a retired request
            // cannot revoke a live sibling's independent result authority.
            state.fail_all(
                McpError::invalid_request(
                    "Peer final extension response lost its admitted result source",
                ),
                ExecutionTerminalReason::ConnectionLost,
            );
            return Ok(());
        }
        let generation = pending.record.execution_generation;
        let expires_at = Instant::now()
            .checked_add(self.tombstone_retention)
            .ok_or_else(|| {
                McpError::internal_error("Tombstone retention exceeds the clock range")
            })?;
        let pending = state
            .pending
            .remove(&correlation_key)
            .expect("the exact pending owner remains live until its terminal transition");
        let owned_request_id = pending.record.request_id;
        state.tombstones.insert(
            correlation_key,
            Tombstone {
                generation,
                expires_at,
                subscription: pending.subscription,
                retain_late_response_diagnostic: true,
            },
        );
        let accepts_task_result =
            state.result_peer_era == ResultPeerEra::Modern && pending.method == TOOLS_CALL;
        let retain_subscription_listen = pending.subscription.is_some();
        let decoded = match DecodedFinalResponse::admit(
            response,
            raw_result,
            received_at,
            state.result_peer_era,
            accepts_task_result,
            retain_subscription_listen,
            pending.extension_result.as_ref(),
        ) {
            Ok(decoded) => decoded,
            Err(error) => {
                state.retain_terminal(
                    (owned_request_id, generation),
                    pending.owner_dropped,
                    ExecutionTerminalRecord {
                        terminal_state: ExecutionTerminalState::Failed,
                        terminal_reason: ExecutionTerminalReason::PeerProtocol,
                        final_delivered: false,
                        cancellation_committed: false,
                        cancellation_transport_attempts: 0,
                        local_cancellation_event: false,
                        waiter_release: true,
                        tombstone: true,
                    },
                    Err(error),
                );
                return Ok(());
            }
        };
        state.retain_terminal(
            (owned_request_id, generation),
            pending.owner_dropped,
            ExecutionTerminalRecord {
                terminal_state: ExecutionTerminalState::Response,
                terminal_reason: ExecutionTerminalReason::FinalResponse,
                final_delivered: true,
                cancellation_committed: false,
                cancellation_transport_attempts: 0,
                local_cancellation_event: false,
                waiter_release: true,
                tombstone: true,
            },
            Ok(Box::new(decoded)),
        );
        Ok(())
    }

    fn service_pending_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        received_at: Option<Instant>,
    ) -> McpResult<Instant> {
        let now = Instant::now();
        state.prune_abandoned_reverse_requests();
        state.prune_tombstones(now);
        state.prune_retained_terminals(now);
        // A failed older write retires every still-pending request. Elect
        // all stops first, then give the queued controls wire priority.
        let observed_at = received_at.unwrap_or_else(Instant::now);
        let controls = self.select_stopped_controls_locked(state, observed_at)?;
        if controls.is_empty() && state.deferred_cancellations.is_empty() {
            return Ok(observed_at);
        }
        self.flush_deferred_cancellations_locked(cx, state)?;
        for control in controls {
            self.send_cancellation_control_locked(cx, state, control)?;
        }
        // Older writes can block. Reconcile stops during that work before
        // admission, but never move a reader's original frame timestamp.
        let observed_at = received_at.unwrap_or_else(Instant::now);
        for control in self.select_stopped_controls_locked(state, observed_at)? {
            self.send_cancellation_control_locked(cx, state, control)?;
        }
        Ok(observed_at)
    }

    fn select_stopped_controls_locked(
        &self,
        state: &mut ExecutorState<T>,
        observed_at: Instant,
    ) -> McpResult<Vec<PendingCancellationControl>> {
        // Scan once even on a busy reader. Drops precede newly observed
        // expirations regardless of the pending map's iteration order.
        let mut abandoned = Vec::new();
        let mut expired = Vec::new();
        for pending in state.pending.values() {
            if pending.owner_dropped.get() {
                abandoned.push(pending.record.correlation_key.clone());
                continue;
            }
            // The native writer owns the admission deadline until flush.
            if !pending.record.send_committed {
                continue;
            }
            let reason = if pending.caller_stopped() {
                ExecutionTerminalReason::CallerCancelled
            } else if observed_at >= pending.record.absolute_deadline {
                ExecutionTerminalReason::AbsoluteTimeout
            } else if observed_at >= pending.record.idle_deadline {
                ExecutionTerminalReason::IdleTimeout
            } else {
                continue;
            };
            expired.push((pending.record.request_id.clone(), reason));
        }
        let mut controls = Vec::with_capacity(abandoned.len() + expired.len());
        for key in abandoned {
            if let Some(control) = state.abandon_pending(key, self.tombstone_retention)? {
                controls.push(control);
            }
        }
        for (request_id, reason) in expired {
            if let Some(control) =
                self.select_pending_cancellation_locked(state, &request_id, reason, true)?
            {
                controls.push(control);
            }
        }
        Ok(controls)
    }

    fn flush_deferred_cancellations_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
    ) -> McpResult<()> {
        if state.has_external_writer() {
            return Ok(());
        }
        while !state.deferred_cancellations.is_empty() {
            // Keep both maintenance and write admission inside this turn.
            // If maintenance spends the last poll, leave the front control
            // untouched rather than requeueing it behind its siblings.
            if cx.checkpoint().is_err() || cx.checkpoint().is_err() {
                break;
            }
            let cancellation = state
                .deferred_cancellations
                .pop_front()
                .expect("a deferred cancellation remains queued under the executor lock");
            if let Some(unsent) =
                self.write_admitted_cancellation_control_locked(cx, state, cancellation)?
            {
                // Restore the slot we just removed. Do not spin on a full queue.
                state.deferred_cancellations.push_front(unsent);
                break;
            }
        }
        Ok(())
    }

    fn admit_cancellation_write(cx: &ExecutionTurn<'_>, state: &ExecutorState<T>) -> bool {
        !state.has_external_writer()
            && state.deferred_cancellations.is_empty()
            && cx.checkpoint().is_ok()
    }

    fn send_cancellation_control_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        cancellation: PendingCancellationControl,
    ) -> McpResult<()> {
        if !Self::admit_cancellation_write(cx, state) {
            return state.defer_cancellation(cancellation);
        }
        self.send_admitted_cancellation_locked(cx, state, cancellation)
    }

    fn send_admitted_cancellation_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        cancellation: PendingCancellationControl,
    ) -> McpResult<()> {
        if let Some(unsent) =
            self.write_admitted_cancellation_control_locked(cx, state, cancellation)?
        {
            state.defer_cancellation(unsent)?;
        }
        Ok(())
    }

    /// Return ownership only on a proven pre-commit refusal. Count each
    /// synchronous transport attempt, including refused attempts.
    fn write_admitted_cancellation_control_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        cancellation: PendingCancellationControl,
    ) -> McpResult<Option<PendingCancellationControl>> {
        // A full queue may take multiple turns. Reuse the owned ID across
        // attempts, including when the caller already consumed its receipt.
        let key = (cancellation.request_id, cancellation.generation);
        if let Some(record) = state.terminal_records.get_mut(&key) {
            record.cancellation_transport_attempts =
                record.cancellation_transport_attempts.saturating_add(1);
        }
        let result = state
            .transport
            .send_with_commit_status(cx, &cancellation.message);
        match result {
            Ok(()) => Ok(None),
            Err(error) if retryable_send_refusal(cx, &error) => {
                Ok(Some(PendingCancellationControl {
                    request_id: key.0,
                    ..cancellation
                }))
            }
            // The target already owns its cancellation. Preserve the actual
            // disconnect for still-pending siblings and the process owner.
            Err(error) => Err(self.fail_send_locked(state, error)),
        }
    }

    fn cancel_pending_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        request_id: &RequestId,
        reason: ExecutionTerminalReason,
    ) -> McpResult<()> {
        self.cancel_pending_with_notification_locked(cx, state, request_id, reason, true)
    }

    fn cancel_pending_without_notification_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        request_id: &RequestId,
        reason: ExecutionTerminalReason,
    ) -> McpResult<()> {
        self.cancel_pending_with_notification_locked(cx, state, request_id, reason, false)
    }

    fn cancel_pending_with_notification_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        request_id: &RequestId,
        reason: ExecutionTerminalReason,
        notify_peer: bool,
    ) -> McpResult<()> {
        if let Some(cancellation) =
            self.select_pending_cancellation_locked(state, request_id, reason, notify_peer)?
        {
            self.send_cancellation_control_locked(cx, state, cancellation)?;
        }
        Ok(())
    }

    fn select_pending_cancellation_locked(
        &self,
        state: &mut ExecutorState<T>,
        request_id: &RequestId,
        reason: ExecutionTerminalReason,
        notify_peer: bool,
    ) -> McpResult<Option<PendingCancellationControl>> {
        let correlation_key = request_id.correlation_key().map_err(|_| {
            McpError::invalid_params("Request cancellation requires a valid JSON-RPC request ID")
        })?;
        let Some(pending) = state.pending.get(&correlation_key) else {
            return Ok(None);
        };
        if !pending.frame_written {
            // No complete request was published. Release the reservation
            // without a wire cancellation, tombstone, or observer event.
            let pending = state
                .pending
                .remove(&correlation_key)
                .expect("prepared owner exists");
            let key = (
                pending.record.request_id,
                pending.record.execution_generation,
            );
            state.retain_terminal(
                key,
                pending.owner_dropped,
                ExecutionTerminalRecord {
                    terminal_state: ExecutionTerminalState::Cancelled,
                    terminal_reason: reason,
                    final_delivered: false,
                    cancellation_committed: false,
                    cancellation_transport_attempts: 0,
                    local_cancellation_event: false,
                    waiter_release: true,
                    tombstone: false,
                },
                Err(McpError::request_cancelled()),
            );
            return Ok(None);
        }
        // MCP forbids client cancellation of initialize. A local owner still
        // transitions to cancellation, but no peer notification is emitted.
        let notify_peer = notify_peer && pending.method != INITIALIZE;
        // Assemble the selected-era notification before the terminal CAS so a
        // local encoding failure leaves the still-live owner unchanged.
        let cancellation = if notify_peer {
            Some(self.cancellation_control_message(state, request_id)?)
        } else {
            None
        };
        let expires_at = Instant::now()
            .checked_add(self.tombstone_retention)
            .ok_or_else(|| {
                McpError::internal_error("Tombstone retention exceeds the clock range")
            })?;
        let Some(mut pending) = state.pending.remove(&correlation_key) else {
            return Ok(None);
        };
        let owned_request_id = pending.record.request_id.clone();
        pending.record.cancellation_committed = true;
        pending.record.terminal_state = ExecutionTerminalState::Cancelled;
        let generation = pending.record.execution_generation;
        state.tombstones.insert(
            correlation_key,
            Tombstone {
                generation,
                expires_at,
                subscription: pending.subscription,
                retain_late_response_diagnostic: false,
            },
        );
        let mut error = match reason {
            ExecutionTerminalReason::IdleTimeout => {
                request_timeout_error(RequestTimeoutSource::Idle)
            }
            ExecutionTerminalReason::AbsoluteTimeout => {
                request_timeout_error(RequestTimeoutSource::Absolute)
            }
            _ => McpError::request_cancelled(),
        };
        // Deadlines elect the same cancellation terminal as caller teardown,
        // while retaining their cause for diagnostics at the client boundary.
        error.code = McpErrorCode::RequestCancelled;
        state.retain_terminal(
            (owned_request_id.clone(), generation),
            pending.owner_dropped,
            ExecutionTerminalRecord {
                terminal_state: ExecutionTerminalState::Cancelled,
                terminal_reason: reason,
                final_delivered: false,
                cancellation_committed: true,
                cancellation_transport_attempts: 0,
                local_cancellation_event: true,
                waiter_release: true,
                tombstone: true,
            },
            Err(error),
        );
        state.record_cancellation(owned_request_id.clone(), reason);
        Ok(cancellation.map(|message| PendingCancellationControl {
            request_id: owned_request_id,
            generation,
            message,
        }))
    }

    fn route_cancellation_notification_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        notification: &JsonRpcRequest,
    ) -> McpResult<bool> {
        if notification.method != "notifications/cancelled" {
            return Ok(false);
        }
        let era = match state.result_peer_era {
            ResultPeerEra::Legacy => ProtocolEra::Legacy2024,
            ResultPeerEra::Modern => ProtocolEra::Modern2026,
        };
        let Ok(cancellation) =
            CancellationWireMessage::decode(era, CancellationSender::Server, notification)
        else {
            return Ok(true);
        };
        match cancellation {
            CancellationWireMessage::Legacy2024 { params, .. } => {
                let key = params.request_id.correlation_key().ok();
                if let Some(active) = key
                    .as_ref()
                    .and_then(|key| state.pending_reverse_requests.remove(key))
                {
                    active.cancellation.cancel();
                    state.reverse_requests.retain(|request| {
                        !Weak::ptr_eq(&Arc::downgrade(&request.owner), &active.owner)
                    });
                }
            }
            CancellationWireMessage::Modern2026 { params, .. } => {
                if state.owns_subscription_teardown(&params.request_id) {
                    self.cancel_pending_without_notification_locked(
                        cx,
                        state,
                        &params.request_id,
                        ExecutionTerminalReason::PeerSubscriptionTeardown,
                    )?;
                }
            }
        }
        Ok(true)
    }

    fn cancellation_control_message(
        &self,
        state: &ExecutorState<T>,
        request_id: &RequestId,
    ) -> McpResult<JsonRpcMessage> {
        cancellation_control_message_for_era(state.result_peer_era, request_id)
    }

    #[cfg(feature = "tasks")]
    fn route_task_subscription_notification_locked(
        &self,
        cx: &ExecutionTurn<'_>,
        state: &mut ExecutorState<T>,
        notification: &JsonRpcRequest,
        source: Option<&[u8]>,
        received_at: Instant,
    ) -> McpResult<bool> {
        let acknowledgement = notification.method == NOTIFICATIONS_SUBSCRIPTIONS_ACKNOWLEDGED;
        if notification.id.is_some()
            || (!acknowledgement && notification.method != TASK_STATUS_NOTIFICATION)
        {
            return Ok(false);
        }
        let Some(params) = notification.params.as_ref() else {
            return Ok(false);
        };
        // Select the exact routable generation before decoding a filter or
        // copying a potentially large completed result from a shared stream.
        let Some(correlation) = subscription_event_key(params) else {
            return Ok(false);
        };
        if let Some(kind) = state.retired_subscription(&correlation) {
            return Ok(!acknowledgement || kind == SubscriptionKind::Tasks);
        }
        let Some(pending) = state.routable_task_subscription(&correlation) else {
            return Ok(false);
        };
        let key = (
            pending.record.request_id.clone(),
            pending.record.execution_generation,
        );
        let subscription = state.task_subscriptions.get_mut(&key).ok_or_else(|| {
            McpError::internal_error("Tasks subscription disappeared during event routing")
        })?;
        if acknowledgement {
            let accepted = subscription.validate_acknowledgement(&key.0, params)?;
            if let Some(pending) = state.pending.get_mut(&correlation) {
                Self::record_subscription_activity_at(pending, received_at)?;
            }
            subscription.accepted_filter = Some(accepted);
            return Ok(true);
        }
        let Some(accepted_filter) = subscription.accepted_filter.as_ref() else {
            return Err(McpError::invalid_request(
                "Tasks subscription event arrived before acknowledgement",
            ));
        };
        let accepted_task_ids = task_subscription_ids(accepted_filter).map_err(|_| {
            McpError::internal_error("Tasks subscription retained an invalid acknowledgement")
        })?;
        let bytes = match task_subscription_notification_bytes(notification, source) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.fail_subscription_locked(cx, state, &key, error)?;
                return Ok(true);
            }
        };
        let reservation = subscription
            .admits_notification(bytes)
            .then(|| TaskNotificationReservation::reserve(&state.task_subscription_bytes, bytes))
            .flatten();
        let Some(reservation) = reservation else {
            self.fail_subscription_locked(
                cx,
                state,
                &key,
                McpError::internal_error("Tasks subscription event queue is full"),
            )?;
            return Ok(true);
        };
        // Native ingress carries the same admitted source as the typed frame.
        // Reconstructing it from params would lose the completed result bytes.
        let task_notification: TaskStatusNotification = match source {
            Some(source) => serde_json::from_slice(source),
            None => serde_json::from_value(serde_json::json!({
                "jsonrpc": fastmcp_protocol::JSONRPC_VERSION,
                "method": TASK_STATUS_NOTIFICATION,
                "params": params,
            })),
        }
        .map_err(|_| McpError::invalid_request("Tasks subscription event is invalid"))?;
        let source_owner = task_notification
            .params
            .meta
            .as_ref()
            .and_then(|metadata| metadata.get(FINAL_SUBSCRIPTION_ID_META_KEY))
            .and_then(|value| serde_json::from_value::<RequestId>(value.clone()).ok());
        if !source_owner
            .as_ref()
            .is_some_and(|source_owner| source_owner.correlates_with(&key.0))
        {
            return Err(McpError::invalid_request(
                "Tasks subscription event source owner does not match its admitted frame",
            ));
        }
        if !accepted_task_ids.as_ref().is_some_and(|task_ids| {
            task_ids
                .iter()
                .any(|task_id| task_id == &task_notification.params.task.base().task_id)
        }) {
            return Err(McpError::invalid_request(
                "Tasks subscription event taskId is outside the acknowledged filter",
            ));
        }
        if let Some(pending) = state.pending.get_mut(&correlation) {
            Self::record_subscription_activity_at(pending, received_at)?;
        }
        subscription.retained_bytes += bytes;
        subscription
            .notifications
            .push_back(RetainedTaskNotification {
                notification: task_notification,
                reservation,
            });
        Ok(true)
    }

    #[cfg(feature = "tasks")]
    fn require_modern_tasks_era(&self) -> McpResult<()> {
        if self.state.borrow().result_peer_era != ResultPeerEra::Modern {
            return Err(McpError::invalid_request(
                "The final Tasks extension requires a modern peer era",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "tasks")]
    fn decode_final_core_request(&self, request: &Request) -> McpResult<CoreRequest> {
        request.validate().map_err(McpError::invalid_params)?;
        CoreRequest::decode(
            ProtocolEra::Modern2026,
            &request.method,
            request.params.as_ref(),
        )
        .map_err(|_| McpError::invalid_params("Invalid final core request for Tasks execution"))
    }

    #[cfg(feature = "tasks")]
    fn decode_final_core_request_from_execution(
        &self,
        execution: &RequestExecution<T>,
    ) -> McpResult<CoreRequest> {
        CoreRequest::decode(
            ProtocolEra::Modern2026,
            &execution.method,
            execution.params.as_ref(),
        )
        .map_err(|_| McpError::invalid_params("Invalid final core request for Tasks execution"))
    }

    #[cfg(feature = "tasks")]
    fn task_request_wire(request: &Request) -> McpResult<Value> {
        // The request serializer checks the caller's version, ID and params.
        // Rebuilding the envelope can silently repair a bad version or panic
        // in json! when an edited integer ID refuses serialization.
        serde_json::to_value(request)
            .map_err(|_| McpError::invalid_params("Invalid Tasks JSON-RPC request"))
    }

    #[cfg(feature = "tasks")]
    fn decode_tasks_get_request(&self, request: &Request) -> McpResult<GetTaskParams> {
        TaskMethodRequest::<GetTaskParams>::decode(Self::task_request_wire(request)?)
            .map(|request| request.params)
            .map_err(|_| McpError::invalid_params("Invalid final tasks/get request"))
    }

    #[cfg(feature = "tasks")]
    fn admit_tasks_update_request(request: &Request, task: &Task) -> McpResult<()> {
        let Some(input_requests) = task.input_requests() else {
            return Err(McpError::invalid_params(
                "tasks/update requires an input_required final task",
            ));
        };
        let ledger = TaskInputLedger::from_requests(input_requests).map_err(|_| {
            McpError::invalid_params("Task input requests are not an admitted ledger")
        })?;
        let wire = Self::task_request_wire(request)?;
        let update = TaskMethodRequest::<UpdateTaskParams>::decode_update(wire, &ledger)
            .map_err(|_| McpError::invalid_params("Invalid final tasks/update request"))?
            .params;
        if update.task_id != task.base().task_id {
            return Err(McpError::invalid_params(
                "tasks/update request taskId does not match the retained task",
            ));
        }
        crate::task_wait::admit_task_input_keys(input_requests, &update.input_responses)?;
        crate::task_wait::admit_input_retention(task)
    }

    #[cfg(feature = "tasks")]
    fn decode_tasks_cancel_request(&self, request: &Request) -> McpResult<CancelTaskParams> {
        TaskMethodRequest::<CancelTaskParams>::decode_cancel(Self::task_request_wire(request)?)
            .map(|request| request.params)
            .map_err(|_| McpError::invalid_params("Invalid final tasks/cancel request"))
    }

    #[cfg(feature = "tasks")]
    fn decode_tasks_subscription_request(
        &self,
        request: &Request,
    ) -> McpResult<SubscriptionFilter> {
        if request.method != SUBSCRIPTIONS_LISTEN {
            return Err(McpError::invalid_params(
                "Tasks subscription execution requires subscriptions/listen",
            ));
        }
        self.decode_final_core_request(request)?;
        let params: FinalSubscriptionsListenParams = request
            .params
            .clone()
            .ok_or_else(|| McpError::invalid_params("Tasks subscription requires parameters"))
            .and_then(|params| {
                serde_json::from_value(params).map_err(|_| {
                    McpError::invalid_params("Tasks subscription parameters are invalid")
                })
            })?;
        if task_subscription_ids(&params.notifications)
            .map_err(|_| McpError::invalid_params("Tasks subscription filter is invalid"))?
            .is_none()
        {
            return Err(McpError::invalid_params(
                "Tasks subscription requires a taskIds filter",
            ));
        }
        Ok(params.notifications)
    }

    fn route_stream_notification_locked(
        &self,
        state: &mut ExecutorState<T>,
        notification: &JsonRpcRequest,
        raw_params: Option<&str>,
        received_at: Instant,
    ) -> McpResult<bool> {
        if notification.method != "notifications/progress" {
            return Self::route_extension_notification_locked(state, notification, raw_params);
        }
        let Some(params) = notification.params.as_ref().and_then(Value::as_object) else {
            return Ok(false);
        };
        // Optional members must be absent or typed. In particular, a null or
        // malformed total/message cannot acquire idle-timer authority.
        if ["total", "message", "_meta"]
            .iter()
            .any(|key| params.get(*key).is_some_and(Value::is_null))
        {
            return Ok(false);
        }
        let decoded = match raw_params {
            Some(raw_params) => {
                ServerNotification::decode_with_raw_params(notification, raw_params)
            }
            None => ServerNotification::decode(notification),
        };
        let Ok(ServerNotification::Progress(progress)) = decoded else {
            return Ok(false);
        };
        let Some(progress_key) = progress_marker_key(&progress.progress_token) else {
            return Ok(false);
        };
        let Some(pending) = state.progress_owner(&progress_key) else {
            return Ok(false);
        };
        if pending
            .last_progress
            .as_ref()
            .is_some_and(|prior| progress.progress.cmp(prior).is_le())
        {
            return Ok(false);
        }
        let correlation_key = pending.record.correlation_key.clone();
        let generation = pending.record.execution_generation;
        let owned_request_id = pending.record.request_id.clone();
        let stream_key = (owned_request_id, generation);
        let next_idle = if pending.timeout_policy.resets_idle_on_matching_progress() {
            let next_idle = received_at
                .checked_add(pending.timeout_policy.idle_timeout())
                .ok_or_else(|| {
                    McpError::internal_error("Client idle deadline exceeds the clock range")
                })?;
            Some(next_idle.min(pending.record.absolute_deadline))
        } else {
            None
        };
        // The public stream is a typed JSON-RPC value. Restore the admitted
        // numeric lexemes directly instead of sending exact values through
        // serde_json::to_value, which normalizes exponent spellings.
        let mut retained = notification.clone();
        let retained_params = retained
            .params
            .as_mut()
            .and_then(Value::as_object_mut)
            .expect("typed progress admission requires object parameters");
        retained_params.insert(
            "progress".to_owned(),
            Value::Number(
                progress
                    .progress
                    .as_str()
                    .parse::<serde_json::Number>()
                    .expect("validated progress number must parse as serde_json::Number"),
            ),
        );
        if let Some(total) = &progress.total {
            retained_params.insert(
                "total".to_owned(),
                Value::Number(
                    total
                        .as_str()
                        .parse::<serde_json::Number>()
                        .expect("validated progress total must parse as serde_json::Number"),
                ),
            );
        }
        if let ProgressMarker::Number(marker) = &progress.progress_token {
            retained_params.insert(
                "progressToken".to_owned(),
                Value::Number(marker.to_number()),
            );
        }
        // Only a retained event may advance progress or renew the idle clock.
        state.stream_notifications.push(stream_key, retained)?;
        let pending = state
            .pending
            .get_mut(&correlation_key)
            .expect("the admitted progress owner remains live until stream commit");
        pending.last_progress = Some(progress.progress);
        if let Some(next_idle) = next_idle {
            pending.record.idle_deadline = next_idle;
        }
        Ok(true)
    }

    fn route_extension_notification_locked(
        state: &mut ExecutorState<T>,
        notification: &JsonRpcRequest,
        raw_params: Option<&str>,
    ) -> McpResult<bool> {
        // A metadata value alone is never an owner. Only an explicit extension
        // request retains the frozen descriptor and current negotiated settings
        // that can issue this capsule. Ordinary core requests cannot acquire
        // extension behavior from connection discovery or peer metadata.
        let owner = state.routable_requests().find_map(|pending| {
            let admission = pending.extension_result.as_ref()?;
            let correlation = admission.admit_stream_notification(
                notification,
                raw_params,
                &pending.record.correlation_key,
            )?;
            (correlation.correlation_key() == &pending.record.correlation_key).then(|| {
                (
                    pending.record.request_id.clone(),
                    pending.record.execution_generation,
                )
            })
        });
        let Some(owner) = owner else {
            return Ok(false);
        };
        // Extensions have no implicit progress semantics. Retaining an event
        // cannot extend idle/absolute bounds or change terminal selection.
        state
            .stream_notifications
            .push(owner, notification.clone())?;
        Ok(true)
    }
}

/// Returns whether the selected protocol table admits an ID-bearing request
/// from the server at the client ingress boundary.
///
/// This is deliberately table-driven instead of treating every JSON-RPC
/// request as a callback. In particular, `completion/complete` is always
/// client-to-server, elicitation is absent from both selected core tables,
/// and the final table deliberately excludes historical reverse callbacks.
fn server_request_is_admitted(peer_era: ResultPeerEra, request: &JsonRpcRequest) -> bool {
    if request.id.is_none() {
        return false;
    }
    match peer_era {
        ResultPeerEra::Legacy => LEGACY_2024_11_05_METHODS.iter().any(|method| {
            method.name == request.method
                && method.envelope == Legacy2024EnvelopeKind::Request
                && matches!(
                    method.direction,
                    Legacy2024Direction::ServerToClient | Legacy2024Direction::Bidirectional
                )
        }),
        ResultPeerEra::Modern => FINAL_2026_07_28_METHODS.iter().any(|method| {
            method.name == request.method
                && method.envelope == Final2026EnvelopeKind::Request
                && method.direction.admits_sender(Final2026Peer::Server)
        }),
    }
}

/// Applies the pinned method-level schema after the selected-era table has
/// admitted a reverse request. Final-era request admission is unchanged: its
/// active table contains no server-to-client request methods.
fn legacy_reverse_request_params_are_admitted(
    peer_era: ResultPeerEra,
    request: &JsonRpcRequest,
) -> bool {
    match peer_era {
        ResultPeerEra::Legacy => {
            validate_legacy_2024_11_05_method_params(&request.method, request.params.as_ref())
                .is_ok()
        }
        ResultPeerEra::Modern => true,
    }
}

fn cancellation_control_message_for_era(
    peer_era: ResultPeerEra,
    request_id: &RequestId,
) -> McpResult<JsonRpcMessage> {
    let cancellation = match peer_era {
        ResultPeerEra::Legacy => CancellationWireMessage::Legacy2024 {
            sender: CancellationSender::Client,
            params: CancelledParams {
                request_id: request_id.clone(),
                reason: None,
                meta: None,
            },
        },
        ResultPeerEra::Modern => CancellationWireMessage::Modern2026 {
            sender: CancellationSender::Client,
            params: FinalCancelledNotificationParams {
                request_id: request_id.clone(),
                reason: None,
                meta: None,
                additional: BTreeMap::new(),
            },
        },
    };
    cancellation
        .encode()
        .map(JsonRpcMessage::Request)
        .map_err(|error| {
            McpError::invalid_params(format!("Invalid cancellation control parameters: {error}"))
        })
}

#[cfg(feature = "tasks")]
fn subscription_event_key(params: &Value) -> Option<CorrelationKey> {
    let id = params.get("_meta")?.get(FINAL_SUBSCRIPTION_ID_META_KEY)?;
    serde_json::from_value::<RequestId>(id.clone())
        .ok()?
        .correlation_key()
        .ok()
}

/// One request-owned response stream handle.
///
/// Dropping a live handle promptly selects its local terminal transition and
/// queues its one bounded cancellation notification. The next executor
/// operation owns the transport send, so `Drop` never performs I/O while it
/// holds the shared executor state.
pub struct RequestExecution<T> {
    request_id: RequestId,
    generation: u64,
    owner_dropped: OwnerDropped,
    state: SharedExecutorState<T>,
    /// Captured in the send-commit transaction, before another driver can
    /// retire this owner. Ordinary executions allocate no lifetime snapshot.
    #[cfg(unix)]
    subscription_lifetime: Option<Arc<SubscriptionLifetime>>,
    // Only the Tasks decoders re-read the request that opened an execution.
    #[cfg(feature = "tasks")]
    method: String,
    #[cfg(feature = "tasks")]
    params: Option<Value>,
    #[cfg(feature = "tasks")]
    task_operation: Option<TaskExecutionOperation>,
    tombstone_retention: Duration,
    completed: bool,
}

impl<T> std::fmt::Debug for RequestExecution<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Unlike the local generation, a wire ID can be arbitrary caller text.
        f.debug_struct("RequestExecution")
            .field("generation", &self.generation)
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl<T> RequestExecution<T> {
    /// Returns the lifetime captured at send commitment, including after a
    /// racing driver retires the pending record. The supervisor separately
    /// checks the terminal disposition before permitting restoration.
    #[cfg(unix)]
    pub(crate) fn subscription_lifetime(&self) -> Option<SubscriptionLifetime> {
        self.subscription_lifetime.as_deref().cloned()
    }

    /// Queue readers can run while ingress still has an earlier partial line.
    pub(crate) fn is_pending_subscription(&self) -> bool {
        self.matches_subscription(&self.state.borrow(), |_, pending| pending.frame_written)
    }

    /// Whether this exact generation can receive the current notification.
    pub(crate) fn accepts_subscription_frame(&self) -> bool {
        self.matches_subscription(&self.state.borrow(), ExecutorState::is_routable)
    }

    fn matches_subscription(
        &self,
        state: &ExecutorState<T>,
        eligible: impl FnOnce(&ExecutorState<T>, &PendingExecution) -> bool,
    ) -> bool {
        if self.completed {
            return false;
        }
        let Ok(key) = self.request_id.correlation_key() else {
            return false;
        };
        state.pending.get(&key).is_some_and(|pending| {
            pending.record.execution_generation == self.generation
                && pending.subscription.is_some()
                && eligible(state, pending)
        })
    }

    /// Observes the winning terminal without consuming its owned outcome.
    pub(crate) fn terminal_reason(&self) -> Option<ExecutionTerminalReason> {
        self.state
            .borrow()
            .terminal_records
            .get(&(self.request_id.clone(), self.generation))
            .map(|record| record.terminal_reason)
    }

    /// After a proven child exit, restore only a live or interrupted listener.
    /// A missing receipt alone cannot distinguish a live request from one
    /// that completed before the exit and aged out of retention.
    #[cfg(unix)]
    pub(super) fn subscription_can_restart(&self) -> bool {
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(self);
        self.matches_subscription(&state, |_, pending| pending.frame_written)
            || state.terminal_records.get(&key).is_some_and(|record| {
                record.terminal_reason == ExecutionTerminalReason::ConnectionLost
            })
    }

    /// Once a listener leaves routing, its unread events can live only as
    /// long as this generation's successful response or peer teardown.
    pub(super) fn subscription_queue_deadline(&self) -> Option<Instant> {
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(self);
        let reason = state.terminal_records.get(&key)?.terminal_reason;
        if !matches!(
            reason,
            ExecutionTerminalReason::FinalResponse
                | ExecutionTerminalReason::PeerSubscriptionTeardown
        ) {
            return None;
        }
        Some(state.terminal_retention.get(&key)?.expires_at)
    }

    /// Catalog and Memory data live outside the executor. Check their exact
    /// generation before a listener or resource relay drains that data.
    pub(super) fn subscription_event_status(&self) -> McpResult<Option<ExecutionTerminalReason>> {
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(self);
        if let Some(record) = state.terminal_records.get(&key) {
            if record.terminal_reason != ExecutionTerminalReason::PeerSubscriptionTeardown
                && let Some(Err(error)) = state.completed.get(&key)
            {
                return Err(error.clone());
            }
            return Ok(Some(record.terminal_reason));
        }
        if self.matches_subscription(&state, |_, pending| pending.frame_written) {
            return Ok(None);
        }
        Err(McpError::internal_error(
            "Request execution terminal result expired before it was consumed",
        ))
    }

    /// A connection-owned drive can fail while sending a timeout control.
    /// Deliver the elected timeout once, as `wait_for_terminal` does. Leave
    /// other outcomes alone, including explicit cancellation write errors.
    pub(super) fn take_timeout_or(&mut self, drive_error: McpError) -> McpError {
        if matches!(
            self.terminal_reason(),
            Some(ExecutionTerminalReason::IdleTimeout | ExecutionTerminalReason::AbsoluteTimeout)
        ) && let Ok(Some(TakenTerminal {
            outcome: Err(timeout),
            ..
        })) = self.take_terminal_outcome()
        {
            return timeout;
        }
        drive_error
    }

    /// Returns the raw failure, including cancellation by the peer.
    pub(crate) fn terminal_error(&self) -> Option<McpError> {
        match self
            .state
            .borrow()
            .completed
            .get(&(self.request_id.clone(), self.generation))
        {
            Some(Err(error)) => Some(error.clone()),
            _ => None,
        }
    }

    /// Returns the exact request ID committed for this execution.
    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Returns this request ID's monotonic local execution generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Distinguishes a consumed handle from a newly observed peer failure.
    #[cfg(feature = "tasks")]
    pub(crate) const fn is_completed(&self) -> bool {
        self.completed
    }

    /// Removes request-owned streaming notifications in peer arrival order.
    ///
    /// Admits structurally valid progress with this execution's exact token,
    /// and descriptor-correlated notifications for explicit negotiated extension
    /// requests. Extension events do not reset idle deadlines. Generic or
    /// unowned notifications remain executor-level activity.
    ///
    /// Each stream holds at most 1,024 events or 16 MiB of serialized JSON,
    /// whichever comes first. Draining also releases its share of the 32 MiB
    /// budget across ordinary progress and extension streams. An expired
    /// result releases its unread stream, so a later drain is empty.
    pub fn take_stream_notifications(&mut self) -> McpResult<Vec<JsonRpcRequest>> {
        if self.completed {
            return Err(McpError::invalid_request(
                "Request execution result was already consumed",
            ));
        }
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(self);
        Ok(state.stream_notifications.take(&key))
    }

    /// Check for work before yielding without taking ownership of an event.
    pub(super) fn has_observed_notification(&self, method: Option<&str>) -> bool {
        self.state
            .borrow()
            .notifications
            .messages
            .iter()
            .any(|(event, _)| event.matches(self.generation, method))
    }

    /// Release only the charge for the event about to reach the observer.
    /// An error or cancellation in that callback leaves the rest in FIFO
    /// order, including earlier, later and ambiguous connection traffic.
    pub(super) fn pop_observed_notification(
        &mut self,
        method: Option<&str>,
    ) -> Option<JsonRpcRequest> {
        let mut state = self.state.borrow_mut();
        let queue = &mut state.notifications;
        let index = queue
            .messages
            .iter()
            .position(|(event, _)| event.matches(self.generation, method))?;
        let (event, bytes) = queue.messages.remove(index)?;
        queue.bytes -= bytes;
        Some(event.request)
    }

    /// Empty queues are removed on the last pop. A full driver can check for
    /// buffered work without moving an event or delaying a bare terminal.
    pub(super) fn has_stream_notification(&self) -> bool {
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(self);
        state.stream_notifications.queues.contains_key(&key)
    }

    /// Single-event readers must leave unread siblings charged to the executor.
    pub(super) fn pop_stream_notification(&mut self) -> Option<JsonRpcRequest> {
        let mut state = self.state.borrow_mut();
        let key = state.prepare_event_read(self);
        state.stream_notifications.pop_front(&key)
    }

    fn ensure_owner(&self, state: &SharedExecutorState<T>) -> McpResult<()> {
        if !SharedExecutorState::ptr_eq(&self.state, state) {
            return Err(McpError::invalid_params(
                "Request execution belongs to a different executor",
            ));
        }
        if self.completed {
            return Err(McpError::invalid_request(
                "Request execution result was already consumed",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "tasks")]
    fn ensure_task_operation(
        &self,
        accepts: impl FnOnce(&TaskExecutionOperation) -> bool,
    ) -> McpResult<()> {
        self.ensure_owner(&self.state)?;
        if self
            .task_operation
            .as_ref()
            .is_none_or(|operation| !accepts(operation))
        {
            return Err(McpError::invalid_params(
                "Request execution does not own the required Tasks operation",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "tasks")]
    fn task_id_for(
        &self,
        select: impl FnOnce(&TaskExecutionOperation) -> Option<&TaskId>,
    ) -> McpResult<TaskId> {
        self.ensure_owner(&self.state)?;
        self.task_operation
            .as_ref()
            .and_then(select)
            .cloned()
            .ok_or_else(|| {
                McpError::invalid_params(
                    "Request execution does not own the required Tasks operation",
                )
            })
    }

    fn take_terminal_outcome(&mut self) -> McpResult<Option<TakenTerminal>> {
        if self.completed {
            return Err(McpError::invalid_request(
                "Request execution result was already consumed",
            ));
        }
        let mut state = self.state.borrow_mut();
        let now = Instant::now();
        state.prune_retained_terminals(now);
        let key = (self.request_id.clone(), self.generation);
        let outcome = state.completed.remove(&key);
        let Some(outcome) = outcome else {
            let correlation_key = self.request_id.correlation_key().map_err(|_| {
                McpError::invalid_params("Request execution owns an invalid JSON-RPC request ID")
            })?;
            if state
                .pending
                .get(&correlation_key)
                .is_some_and(|pending| pending.record.execution_generation == self.generation)
            {
                return Ok(None);
            }
            return Err(McpError::internal_error(
                "Request execution terminal result expired before it was consumed",
            ));
        };
        state.terminal_records.remove(&key);
        state.terminal_retention.remove(&key);
        let stream = state.stream_notifications.take(&key);
        self.completed = true;
        Ok(Some(TakenTerminal {
            outcome,
            stream,
            #[cfg(feature = "tasks")]
            subscription: state.task_subscriptions.remove(&key),
        }))
    }
}

impl<T> Drop for RequestExecution<T> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }

        self.owner_dropped.set(true);
        let Ok(mut state) = self.state.try_borrow_mut() else {
            return;
        };
        let Ok(correlation_key) = self.request_id.correlation_key() else {
            return;
        };
        if state
            .pending
            .get(&correlation_key)
            .is_none_or(|pending| pending.record.execution_generation != self.generation)
        {
            state.release_terminal(&(self.request_id.clone(), self.generation));
            return;
        }
        let abandoned = state.abandon_pending(correlation_key, self.tombstone_retention);
        if let Ok(Some(control)) = abandoned {
            let _ = state.defer_cancellation(control);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastmcp_transport::CodecError;

    mod extension_notifications {
        use super::*;
        use crate::session::ClientExtensionRuntime;
        use fastmcp_protocol::extensions::{
            ClientExtensionDiscovery, ExtensionDescriptor, ExtensionDescriptorRegistry,
            ExtensionDirection, ExtensionFallbackPolicy, ExtensionHttpEraDisposition,
            ExtensionMethodDescriptor, ExtensionNegotiationResolver,
            ExtensionNotificationDescriptor, ExtensionSettings, ExtensionSettingsSchema,
            StdioCorrelationCodec, StdioCorrelationDescriptor,
        };
        use fastmcp_transport::memory::{
            MemoryRecvHalf, MemorySendHalf, MemoryTransport,
            create_memory_transport_pair_with_capacity,
        };
        use fastmcp_transport::{ClientTransportRecvHalf, TransportRecvHalf, TransportSendHalf};
        use serde_json::json;

        const METHOD: &str = "example/watch";
        const EVENT: &str = "example/change";
        const KEY: &str = "com.example/request";

        struct SplitMemory {
            reader: MemoryRecvHalf,
            writer: MemorySendHalf,
        }

        impl Transport for SplitMemory {
            fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                self.writer.send(cx, message)
            }
            fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                self.reader.recv(cx)
            }
            fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
                self.reader.close(cx)?;
                self.writer.close(cx)
            }
        }

        impl SplitMemory {
            fn receive_frame(&mut self, cx: &Cx) -> Result<ReceivedTransportFrame, TransportError> {
                self.reader.recv_with_source(cx)
            }
        }

        fn admission() -> ClientExtensionResultAdmission {
            let id = fastmcp_protocol::ExtensionId::parse("com.example/events").unwrap();
            let mut registry = ExtensionDescriptorRegistry::new();
            registry
                .register(ExtensionDescriptor {
                    id: id.clone(),
                    client_settings: ExtensionSettingsSchema {
                        schema_id: "events-client-v1".to_owned(),
                        codec_id: "events-client-v1".to_owned(),
                    },
                    server_settings: ExtensionSettingsSchema {
                        schema_id: "events-server-v1".to_owned(),
                        codec_id: "events-server-v1".to_owned(),
                    },
                    resolver: ExtensionNegotiationResolver {
                        id: "events-settings-v1".to_owned(),
                        version: 1,
                        fallback: ExtensionFallbackPolicy::RejectOneSided,
                    },
                    method: Some(ExtensionMethodDescriptor {
                        name: METHOD.to_owned(),
                        direction: ExtensionDirection::ClientToServer,
                        http_era_disposition: Some(ExtensionHttpEraDisposition::ModernExclusive),
                        legacy_fallback: false,
                    }),
                    notification: Some(ExtensionNotificationDescriptor {
                        name: EVENT.to_owned(),
                        direction: ExtensionDirection::ServerToClient,
                        activation_proof: None,
                    }),
                    result_discriminator: None,
                    routing_headers: Vec::new(),
                    stdio_correlation: Some(StdioCorrelationDescriptor {
                        metadata_key: KEY.to_owned(),
                        methods: vec![EVENT.to_owned()],
                        direction: ExtensionDirection::ServerToClient,
                        codec: StdioCorrelationCodec::RequestId,
                    }),
                })
                .unwrap();
            let runtime = Arc::new(
                ClientExtensionRuntime::new(
                    registry,
                    ClientExtensionDiscovery {
                        extensions: BTreeMap::from([(
                            id.clone(),
                            ExtensionSettings::new(json!({"version": 1})).unwrap(),
                        )]),
                    },
                    || {
                        |_: &ExtensionDescriptor,
                         client: &ExtensionSettings,
                         _: &ExtensionSettings| Ok(client.clone())
                    },
                )
                .unwrap(),
            );
            let discovery = serde_json::from_value(json!({
                "resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": {"extensions": {"com.example/events": {"version": 1}}},
                "ttlMs": 0, "cacheScope": "private",
            }))
            .unwrap();
            let negotiated = runtime.negotiate(&discovery).unwrap();
            runtime.admit_request(&negotiated, &id, METHOD).unwrap()
        }

        fn pair(
            source: bool,
            era: ResultPeerEra,
        ) -> (RequestExecutor<SplitMemory>, MemoryTransport) {
            let (transport, peer) = create_memory_transport_pair_with_capacity(64);
            let (reader, writer) = transport.into_split();
            (
                RequestExecutor::with_source_frame_receiver(
                    SplitMemory { reader, writer },
                    era,
                    source.then_some(SplitMemory::receive_frame),
                ),
                peer,
            )
        }

        fn start(
            executor: &RequestExecutor<SplitMemory>,
            peer: &mut MemoryTransport,
            cx: &Cx,
            id: RequestId,
        ) -> RequestExecution<SplitMemory> {
            let request = JsonRpcRequest::new(
                METHOD,
                Some(json!({"_meta": {"progressToken": id}})),
                id.clone(),
            );
            let execution = executor
                .execute_final_extension_with_timeout_policy(
                    cx,
                    request,
                    RequestTimeoutPolicy::default(),
                    admission(),
                )
                .unwrap();
            let JsonRpcMessage::Request(sent) = peer.recv(cx).unwrap() else {
                panic!("request reached peer");
            };
            assert_eq!(sent.id, Some(id));
            execution
        }

        fn event(id: Value, value: &str) -> JsonRpcMessage {
            JsonRpcMessage::Request(JsonRpcRequest::notification(
                EVENT,
                Some(json!({
                    "value": value, "_meta": {KEY: id},
                })),
            ))
        }

        fn deliver(
            executor: &RequestExecutor<SplitMemory>,
            peer: &mut MemoryTransport,
            cx: &Cx,
            message: &JsonRpcMessage,
        ) {
            peer.send(cx, message).unwrap();
            executor.drive(cx).unwrap();
        }

        #[test]
        fn staged_extension_cannot_claim_notifications_before_its_line_is_written() {
            let cx = Cx::for_testing();
            let executor = external_executor();
            let request = JsonRpcRequest::new(METHOD, Some(json!({})), 17);
            let mut owner = executor
                .prepare_external(
                    &cx,
                    &McpRequestCancellation::new(),
                    request.clone(),
                    ExternalExecutionPolicy::Extension(
                        RequestTimeoutPolicy::default(),
                        admission(),
                    ),
                    |_| Ok(()),
                )
                .unwrap()
                .break_value()
                .unwrap();
            let pending = executor.pending_records();
            let JsonRpcMessage::Request(notification) = event(json!(17), "changed") else {
                unreachable!("event produces a notification");
            };
            let deliver_event = || {
                let frame = source_frame(JsonRpcMessage::Request(notification.clone()));
                executor.drive_frame(&cx, frame).unwrap();
            };
            let check_event = |events: Vec<JsonRpcRequest>| {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].method, notification.method);
                assert_eq!(events[0].params, notification.params);
            };
            assert!(!executor.owns_extension_notification(&notification));
            assert!(executor.next_pending_deadline().is_none());
            deliver_event();
            assert_eq!(executor.pending_records(), pending);
            assert!(owner.take_stream_notifications().unwrap().is_empty());
            check_event(executor.take_notifications());

            executor.external_frame_written(&JsonRpcMessage::Request(request), false);
            assert!(executor.owns_extension_notification(&notification));
            assert!(executor.next_pending_deadline().is_none());
            deliver_event();
            assert_eq!(executor.pending_records(), pending);
            check_event(owner.take_stream_notifications().unwrap());
            assert!(executor.take_notifications().is_empty());
            executor.confirm_external_commit(&mut owner).unwrap();
            assert!(executor.pending_records()[0].send_committed);
            assert!(executor.next_pending_deadline().is_some());
        }

        #[test]
        fn negotiated_notifications_are_owned_and_do_not_reset_idle() {
            for source in [false, true] {
                let cx = Cx::for_testing();
                let (executor, mut peer) = pair(source, ResultPeerEra::Modern);
                let mut owners = (1..=24)
                    .map(|id| start(&executor, &mut peer, &cx, RequestId::Number(id)))
                    .collect::<Vec<_>>();
                let mut string_owner = start(
                    &executor,
                    &mut peer,
                    &cx,
                    RequestId::String("17".to_owned()),
                );
                let before = executor.pending_records();
                deliver(
                    &executor,
                    &mut peer,
                    &cx,
                    &event(serde_json::from_str("1.7e1").unwrap(), "numeric"),
                );
                deliver(&executor, &mut peer, &cx, &event(json!("17"), "string"));
                assert_eq!(
                    executor.pending_records(),
                    before,
                    "extension activity cannot reset deadlines"
                );
                for (index, owner) in owners.iter_mut().enumerate() {
                    let events = owner.take_stream_notifications().unwrap();
                    if index == 16 {
                        assert_eq!(events.len(), 1);
                        assert_eq!(events[0].params.as_ref().unwrap()["value"], "numeric");
                    } else {
                        assert!(events.is_empty());
                    }
                }
                assert_eq!(
                    string_owner.take_stream_notifications().unwrap()[0]
                        .params
                        .as_ref()
                        .unwrap()["value"],
                    "string"
                );
                assert!(executor.take_notifications().is_empty());
                let key = RequestId::Number(17).correlation_key().unwrap();
                let old_idle = Instant::now() + Duration::from_secs(1);
                executor
                    .state
                    .borrow_mut()
                    .pending
                    .get_mut(&key)
                    .unwrap()
                    .record
                    .idle_deadline = old_idle;
                let progress = JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/progress",
                    Some(json!({"progressToken": 17, "progress": 1})),
                ));
                deliver(&executor, &mut peer, &cx, &progress);
                assert!(executor.state.borrow().pending[&key].record.idle_deadline > old_idle);
                assert_eq!(owners[16].take_stream_notifications().unwrap().len(), 1);
                // A substantial event is admitted once for the exact owner,
                // even with many same-extension waiters sharing this channel.
                let large = "x".repeat(60 * 1024);
                deliver(&executor, &mut peer, &cx, &event(json!(24), &large));
                assert_eq!(
                    owners[23].take_stream_notifications().unwrap()[0]
                        .params
                        .as_ref()
                        .unwrap()["value"],
                    large
                );
                if !source {
                    // Typed ingress retains no admitted source frame, and an
                    // extension result is admitted only from that source, so
                    // its final response fails the connection closed instead
                    // of completing an owner from re-encoded JSON.
                    // The routing drive publishes it as every owner's
                    // terminal error; later drives report that terminal.
                    deliver(
                        &executor,
                        &mut peer,
                        &cx,
                        &response(24, json!({"resultType":"complete", "owner":24})),
                    );
                    let terminal = executor
                        .terminal_error()
                        .expect("lost source fails the connection");
                    assert_eq!(
                        terminal.message,
                        "Peer final extension response lost its admitted result source"
                    );
                    assert!(executor.try_take_response(&mut owners[23]).is_err());
                    assert!(executor.drive(&cx).is_err());
                    continue;
                }
                for id in (1..=24).rev() {
                    deliver(
                        &executor,
                        &mut peer,
                        &cx,
                        &response(id, json!({"resultType":"complete", "owner":id})),
                    );
                }
                deliver(
                    &executor,
                    &mut peer,
                    &cx,
                    &JsonRpcMessage::Response(JsonRpcResponse::success(
                        RequestId::String("17".to_owned()),
                        json!({"resultType":"complete", "owner":"string"}),
                    )),
                );
                for (index, owner) in owners.iter_mut().enumerate() {
                    assert_eq!(
                        executor
                            .try_take_response(owner)
                            .unwrap()
                            .unwrap()
                            .result
                            .unwrap()["owner"],
                        index + 1
                    );
                }
                assert_eq!(
                    executor
                        .try_take_response(&mut string_owner)
                        .unwrap()
                        .unwrap()
                        .result
                        .unwrap()["owner"],
                    "string"
                );
                assert!(executor.pending_records().is_empty());
                assert!(executor.terminal_error().is_none());
            }
        }

        #[test]
        fn rejected_notifications_cannot_acquire_request_ownership() {
            for source in [false, true] {
                let cx = Cx::for_testing();
                let (executor, mut peer) = pair(source, ResultPeerEra::Modern);
                let mut owner = start(&executor, &mut peer, &cx, RequestId::Number(17));
                let mut ordinary = executor
                    .execute(&cx, JsonRpcRequest::new(METHOD, Some(json!({})), 18))
                    .unwrap();
                peer.recv(&cx).unwrap();
                let before = executor.pending_records();
                for bad in [
                    event(json!(18), "unadmitted ordinary request"),
                    event(json!("17"), "string is not numeric"),
                    event(json!(17.5), "fraction"),
                    event(Value::Null, "null"),
                    event(json!({"id":17}), "object"),
                    event(json!(999), "no active owner"),
                    event(
                        json!(17),
                        &"x".repeat(
                            fastmcp_protocol::MAX_STDIO_EXTENSION_NOTIFICATION_PARAMS_BYTES,
                        ),
                    ),
                    JsonRpcMessage::Request(JsonRpcRequest::notification(
                        EVENT,
                        Some(json!({"_meta":{"com.example/Request":17}})),
                    )),
                    JsonRpcMessage::Request(JsonRpcRequest::notification(
                        "example/other_change",
                        Some(json!({"_meta":{KEY:17}})),
                    )),
                    JsonRpcMessage::Request(JsonRpcRequest::notification(
                        EVENT,
                        Some(
                            json!({"_meta":{KEY:17,"io.modelcontextprotocol/subscriptionId":null}}),
                        ),
                    )),
                ] {
                    deliver(&executor, &mut peer, &cx, &bad);
                    assert_eq!(executor.pending_records(), before);
                    assert!(owner.take_stream_notifications().unwrap().is_empty());
                    assert!(ordinary.take_stream_notifications().unwrap().is_empty());
                    assert_eq!(executor.take_notifications().len(), 1);
                }
                deliver(&executor, &mut peer, &cx, &event(json!(17), "accepted"));
                assert_eq!(
                    owner.take_stream_notifications().unwrap()[0]
                        .params
                        .as_ref()
                        .unwrap()["value"],
                    "accepted"
                );
                let string_id = "a".repeat(43);
                let mut escaped_owner = start(
                    &executor,
                    &mut peer,
                    &cx,
                    RequestId::String(string_id.clone()),
                );
                let raw = format!(
                    r#"{{"value":"escaped","_meta":{{"com.example/request":"{}"}}}}"#,
                    "\\u0061".repeat(43)
                );
                let notification =
                    JsonRpcRequest::notification_with_raw_params(EVENT, raw, 1024).unwrap();
                deliver(
                    &executor,
                    &mut peer,
                    &cx,
                    &JsonRpcMessage::Request(notification),
                );
                if source {
                    assert!(
                        escaped_owner
                            .take_stream_notifications()
                            .unwrap()
                            .is_empty()
                    );
                    assert_eq!(executor.take_notifications().len(), 1);
                } else {
                    // Typed ingress knows only its bounded decoded string;
                    // the original escape spelling is unavailable there.
                    assert_eq!(escaped_owner.take_stream_notifications().unwrap().len(), 1);
                }
                deliver(
                    &executor,
                    &mut peer,
                    &cx,
                    &event(json!(string_id), "canonical"),
                );
                assert_eq!(escaped_owner.take_stream_notifications().unwrap().len(), 1);
                assert!(executor.terminal_error().is_none());
            }
            let cx = Cx::for_testing();
            let (legacy, mut peer) = pair(true, ResultPeerEra::Legacy);
            assert!(
                legacy
                    .execute_final_extension_with_timeout_policy(
                        &cx,
                        JsonRpcRequest::new(METHOD, Some(json!({})), 17),
                        RequestTimeoutPolicy::default(),
                        admission()
                    )
                    .is_err()
            );
            let mut ordinary = legacy
                .execute(&cx, JsonRpcRequest::new(METHOD, Some(json!({})), 17))
                .unwrap();
            peer.recv(&cx).unwrap();
            deliver(&legacy, &mut peer, &cx, &event(json!(17), "legacy"));
            assert!(ordinary.take_stream_notifications().unwrap().is_empty());
            assert_eq!(legacy.take_notifications().len(), 1);
        }

        #[test]
        fn retired_extension_requests_do_not_receive_late_notifications() {
            for source in [false, true] {
                let cx = Cx::for_testing();
                let (executor, mut peer) = pair(source, ResultPeerEra::Modern);
                let mut retired = start(&executor, &mut peer, &cx, RequestId::Number(1));
                let mut sibling = start(&executor, &mut peer, &cx, RequestId::Number(2));
                executor.cancel(&cx, &mut retired).unwrap();
                let JsonRpcMessage::Request(control) = peer.recv(&cx).unwrap() else {
                    panic!("cancellation reaches peer");
                };
                assert_eq!(control.method, "notifications/cancelled");
                assert_eq!(control.params.as_ref().unwrap()["requestId"], 1);
                assert!(
                    executor
                        .execute_final_extension_with_timeout_policy(
                            &cx,
                            JsonRpcRequest::new(METHOD, Some(json!({})), 1),
                            RequestTimeoutPolicy::default(),
                            admission()
                        )
                        .is_err()
                );
                let mut fresh = start(&executor, &mut peer, &cx, RequestId::Number(3));
                for id in [1, 2, 3] {
                    deliver(&executor, &mut peer, &cx, &event(json!(id), "event"));
                }
                assert!(retired.take_stream_notifications().unwrap().is_empty());
                assert_eq!(sibling.take_stream_notifications().unwrap().len(), 1);
                assert_eq!(fresh.take_stream_notifications().unwrap().len(), 1);
                assert_eq!(
                    executor.take_notifications().len(),
                    1,
                    "retired notification has no request authority"
                );
                if !source {
                    // The retired request's late response is absorbed by its
                    // tombstone. A live extension result on typed ingress has
                    // no admitted source frame and fails the connection closed.
                    deliver(
                        &executor,
                        &mut peer,
                        &cx,
                        &response(1, json!({"resultType":"complete", "owner":1})),
                    );
                    assert!(executor.terminal_error().is_none());
                    deliver(
                        &executor,
                        &mut peer,
                        &cx,
                        &response(3, json!({"resultType":"complete", "owner":3})),
                    );
                    let terminal = executor
                        .terminal_error()
                        .expect("lost source fails the connection");
                    assert_eq!(
                        terminal.message,
                        "Peer final extension response lost its admitted result source"
                    );
                    assert!(executor.try_take_response(&mut fresh).is_err());
                    assert!(executor.drive(&cx).is_err());
                    continue;
                }
                for id in [1, 3, 2] {
                    deliver(
                        &executor,
                        &mut peer,
                        &cx,
                        &response(id, json!({"resultType":"complete", "owner":id})),
                    );
                }
                deliver(&executor, &mut peer, &cx, &event(json!(2), "after final"));
                assert!(sibling.take_stream_notifications().unwrap().is_empty());
                assert_eq!(
                    executor.take_notifications().len(),
                    1,
                    "completed request cannot regain notification ownership"
                );
                assert_eq!(
                    executor.try_take_response(&mut retired).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(
                    executor
                        .try_take_response(&mut sibling)
                        .unwrap()
                        .unwrap()
                        .result
                        .unwrap()["owner"],
                    2
                );
                assert_eq!(
                    executor
                        .try_take_response(&mut fresh)
                        .unwrap()
                        .unwrap()
                        .result
                        .unwrap()["owner"],
                    3
                );
                assert!(executor.take_uncorrelated_responses().is_empty());
                assert!(executor.terminal_error().is_none());
            }
        }

        #[test]
        fn extension_notification_queue_is_bounded() {
            let cx = Cx::for_testing();
            let (executor, mut peer) = pair(true, ResultPeerEra::Modern);
            let mut owner = start(&executor, &mut peer, &cx, RequestId::Number(17));
            let before = executor.pending_records();
            for _ in 0..MAX_RETAINED_PEER_ACTIVITY {
                deliver(&executor, &mut peer, &cx, &event(json!(17), "bounded"));
            }
            let retained = || executor.state.borrow().stream_notifications.bytes;
            let full = retained();
            assert!(full > 0);
            peer.send(&cx, &event(json!(17), "overflow")).unwrap();
            assert_eq!(
                executor.drive(&cx).unwrap_err().message,
                "Client request stream queue is full"
            );
            assert_eq!(executor.pending_records(), before);
            assert_eq!(retained(), full);
            let events = owner.take_stream_notifications().unwrap();
            assert_eq!(retained(), 0);
            assert_eq!(events.len(), MAX_RETAINED_PEER_ACTIVITY);
            assert!(
                events
                    .iter()
                    .all(|event| event.params.as_ref().unwrap()["value"] == "bounded")
            );
            deliver(&executor, &mut peer, &cx, &event(json!(17), "after drain"));
            assert_eq!(
                owner.take_stream_notifications().unwrap()[0]
                    .params
                    .as_ref()
                    .unwrap()["value"],
                "after drain"
            );
            assert!(executor.terminal_error().is_none());
        }
    }

    mod originating_caller {
        use super::*;

        fn executor(era: ProtocolEra) -> RequestExecutor<ScriptedTransport> {
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), era)
        }

        fn call(id: i64) -> Request {
            JsonRpcRequest::new(
                TOOLS_CALL,
                Some(serde_json::json!({
                    "name": "caller_probe", "arguments": {},
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": fastmcp_protocol::FINAL_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                })),
                id,
            )
        }

        fn final_response(id: i64) -> JsonRpcResponse {
            JsonRpcResponse::success(
                RequestId::Number(id),
                serde_json::json!({
                    "resultType": "complete",
                    "content": [{"type": "text", "text": "survived"}],
                    "isError": false,
                }),
            )
        }

        fn frame(response: JsonRpcResponse) -> ReceivedTransportFrame {
            ReceivedTransportFrame::admit(serde_json::to_vec(&response).unwrap()).unwrap()
        }

        fn cancellation_ids(executor: &RequestExecutor<ScriptedTransport>) -> Vec<RequestId> {
            executor
                .state
                .borrow()
                .transport
                .sent
                .iter()
                .filter_map(|message| {
                    let JsonRpcMessage::Request(request) = message else {
                        return None;
                    };
                    if request.method != "notifications/cancelled" {
                        return None;
                    }
                    assert!(request.id.is_none());
                    Some(
                        serde_json::from_value(
                            request.params.as_ref().unwrap()["requestId"].clone(),
                        )
                        .unwrap(),
                    )
                })
                .collect()
        }

        #[test]
        fn fresh_ingress_driver_cannot_override_a_cancelled_origin() {
            for era in [ProtocolEra::Legacy2024, ProtocolEra::Modern2026] {
                for raw_result_route in [false, true] {
                    let executor = executor(era);
                    let originating = Cx::for_testing();
                    let live = Cx::for_testing();
                    let mut cancelled = executor.execute(&originating, call(1)).unwrap();
                    let mut sibling = executor.execute(&live, call(2)).unwrap();
                    originating.set_cancel_requested(true);
                    let driver = executor.clone();
                    // Use both external ingress surfaces. Neither is passed
                    // the stopped context, and no explicit cancel() is called.
                    if raw_result_route {
                        driver
                            .route_response_with_raw_result(&live, final_response(1), None)
                            .unwrap();
                        driver
                            .route_response_with_raw_result(&live, final_response(2), None)
                            .unwrap();
                    } else {
                        driver.drive_frame(&live, frame(final_response(1))).unwrap();
                        driver.drive_frame(&live, frame(final_response(2))).unwrap();
                    }
                    assert_eq!(
                        executor.try_take_response(&mut cancelled).unwrap_err().code,
                        McpErrorCode::RequestCancelled
                    );
                    assert_eq!(
                        executor.try_take_response(&mut sibling).unwrap(),
                        Some(final_response(2))
                    );
                    assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(1)]);
                    assert!(
                        executor.take_uncorrelated_responses().is_empty(),
                        "late cancelled final escaped its tombstone"
                    );
                    assert!(executor.terminal_error().is_none());
                    assert!(live.checkpoint().is_ok());
                }
            }
        }

        #[test]
        fn fresh_waiter_observes_origin_cancellation_without_another_peer_read() {
            let executor = RequestExecutor::new(ScriptedTransport::new([Ok(
                JsonRpcMessage::Response(final_response(11)),
            )]));
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let mut execution = executor.execute(&originating, call(11)).unwrap();
            originating.set_cancel_requested(true);
            assert_eq!(
                executor
                    .clone()
                    .wait(&live, &mut execution)
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );
            // A returned cancellation alone would not prove pre-read refusal.
            assert_eq!(executor.state.borrow().transport.received.len(), 1);
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(11)]);
        }

        #[derive(Debug)]
        struct CancelDuringReceive {
            inner: ScriptedTransport,
            originating: Cx,
        }

        impl Transport for CancelDuringReceive {
            fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                self.inner.send(cx, message)
            }
            fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                self.originating.set_cancel_requested(true);
                self.inner.recv(cx)
            }
            fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
                self.inner.close(cx)
            }
        }

        #[test]
        fn origin_cancellation_during_receive_preserves_the_sibling_frame() {
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let executor = RequestExecutor::new(CancelDuringReceive {
                inner: ScriptedTransport::new([Ok(JsonRpcMessage::Response(final_response(22)))]),
                originating: originating.clone(),
            });
            let mut cancelled = executor.execute(&originating, call(21)).unwrap();
            let mut sibling = executor.execute(&live, call(22)).unwrap();
            assert!(originating.checkpoint().is_ok());
            executor.drive(&live).unwrap();
            assert_eq!(
                executor.try_take_response(&mut cancelled).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(
                executor.try_take_response(&mut sibling).unwrap(),
                Some(final_response(22))
            );
            assert!(executor.terminal_error().is_none());
            assert!(live.checkpoint().is_ok());
        }

        #[test]
        fn originating_deadline_uses_its_own_clock_not_the_service_callers_budget() {
            use asupersync::runtime::RuntimeBuilder;
            use asupersync::time::{TimerDriverHandle, VirtualClock};
            use asupersync::{Budget, Time};

            let clock = Arc::new(VirtualClock::new());
            let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
            let runtime = RuntimeBuilder::current_thread()
                .blocking_threads(0, 0)
                .with_timer_driver(timer)
                .build()
                .unwrap();
            let originating = runtime.request_cx_with_budget(
                Budget::INFINITE.with_deadline(Time::from_nanos(10_000_000)),
            );
            let live = Cx::for_testing();
            let executor = executor(ProtocolEra::Modern2026);
            let mut execution = executor.execute(&originating, call(31)).unwrap();
            let observed_at = Instant::now();
            clock.advance(9_999_999);
            executor.poll_timeouts_at(&live, observed_at).unwrap();
            assert_eq!(executor.pending_records().len(), 1);
            assert!(cancellation_ids(&executor).is_empty());
            clock.advance(1);
            executor.poll_timeouts_at(&live, observed_at).unwrap();
            // Neither response-wait timeout nor the live service caller's
            // budget changed; only the origin's virtual deadline elapsed.
            assert!(executor.pending_records().is_empty());
            assert_eq!(
                executor.try_take_response(&mut execution).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(31)]);
            assert!(live.checkpoint().is_ok());
            drop(execution);
            drop(executor);
            drop(originating);
            assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        }

        #[test]
        fn final_response_elected_before_origin_cancellation_stays_final() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let mut execution = executor.execute(&originating, call(41)).unwrap();
            executor
                .drive_frame(&live, frame(final_response(41)))
                .unwrap();
            originating.set_cancel_requested(true);
            executor.poll_timeouts_at(&live, Instant::now()).unwrap();
            assert_eq!(
                executor.try_take_response(&mut execution).unwrap(),
                Some(final_response(41))
            );
            assert!(cancellation_ids(&executor).is_empty());
            assert!(executor.take_cancellation_events().is_empty());
        }

        #[test]
        fn origin_mask_defers_only_its_own_cancellation_until_next_service_turn() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let mut execution = executor.execute(&originating, call(51)).unwrap();
            originating.set_cancel_requested(true);
            originating
                .masked(|| executor.poll_timeouts_at(&live, Instant::now()))
                .unwrap();
            assert_eq!(executor.pending_records().len(), 1);
            assert!(cancellation_ids(&executor).is_empty());
            executor.poll_timeouts_at(&live, Instant::now()).unwrap();
            assert_eq!(
                executor.try_take_response(&mut execution).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(51)]);
        }

        #[test]
        fn new_execution_services_origin_cancellation_before_application_send() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let mut first = executor.execute(&originating, call(61)).unwrap();
            originating.set_cancel_requested(true);
            let second = executor.clone().execute(&live, call(62)).unwrap();
            {
                let state = executor.state.borrow();
                let methods = state
                    .transport
                    .sent
                    .iter()
                    .map(|message| match message {
                        JsonRpcMessage::Request(request) => request.method.as_str(),
                        _ => panic!("client must not send a response here"),
                    })
                    .collect::<Vec<_>>();
                assert_eq!(methods, [TOOLS_CALL, "notifications/cancelled", TOOLS_CALL]);
            }
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(61)]);
            assert_eq!(
                executor.try_take_response(&mut first).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(
                executor.pending_records()[0].request_id,
                *second.request_id()
            );
        }

        #[test]
        fn stopped_service_defers_controls_without_deferring_origin_terminals() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let stopped = Cx::for_testing();
            let live = Cx::for_testing();
            let mut execution = executor.execute(&originating, call(71)).unwrap();
            originating.set_cancel_requested(true);
            stopped.set_cancel_requested(true);
            executor.poll_timeouts_at(&stopped, Instant::now()).unwrap();
            assert!(executor.pending_records().is_empty());
            assert!(cancellation_ids(&executor).is_empty());
            assert_eq!(
                executor.try_take_response(&mut execution).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            executor.poll_timeouts_at(&live, Instant::now()).unwrap();
            executor.poll_timeouts_at(&live, Instant::now()).unwrap();
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(71)]);
        }

        #[test]
        fn all_observed_origin_cancellations_win_before_a_control_send_fails() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let first = executor.execute(&originating, call(81)).unwrap();
            let second = executor.execute(&originating, call(82)).unwrap();
            let sibling = executor.execute(&live, call(83)).unwrap();
            originating.set_cancel_requested(true);
            executor.state.borrow_mut().transport.send_error = Some(std::io::ErrorKind::BrokenPipe);
            assert!(executor.poll_timeouts_at(&live, Instant::now()).is_err());
            let state = executor.state.borrow();
            for execution in [&first, &second] {
                let key = (execution.request_id.clone(), execution.generation);
                assert_eq!(
                    state.terminal_records[&key].terminal_reason,
                    ExecutionTerminalReason::CallerCancelled
                );
            }
            let key = (sibling.request_id.clone(), sibling.generation);
            assert_eq!(
                state.terminal_records[&key].terminal_reason,
                ExecutionTerminalReason::ConnectionLost
            );
        }

        #[test]
        fn connection_failure_preserves_stopped_origins_without_wire_effects() {
            for era in [ProtocolEra::Legacy2024, ProtocolEra::Modern2026] {
                let executor = executor(era);
                let originating = Cx::for_testing();
                let live = Cx::for_testing();
                let mut first = executor.execute(&originating, call(101)).unwrap();
                let mut second = executor.execute(&originating, call(102)).unwrap();
                let mut sibling = executor.execute(&live, call(103)).unwrap();
                originating.set_cancel_requested(true);
                let failure = McpError::internal_error("reader disconnected");
                // This is the connection-owned reader's actual terminal entry
                // point. Do not service timeouts/cancellation first: that
                // would hide the failure fanout's missing origin observation.
                executor.fail_connection(failure.clone());
                executor.fail_connection(McpError::internal_error("duplicate failure"));
                {
                    let state = executor.state.borrow();
                    assert_eq!(state.transport.sent.len(), 3);
                    assert!(state.pending.is_empty());
                    assert!(state.deferred_cancellations.is_empty());
                    assert!(state.tombstones.is_empty());
                    for execution in [&first, &second] {
                        let record = &state.terminal_records
                            [&(execution.request_id.clone(), execution.generation)];
                        assert_eq!(record.terminal_state, ExecutionTerminalState::Cancelled);
                        assert_eq!(
                            record.terminal_reason,
                            ExecutionTerminalReason::CallerCancelled
                        );
                        assert!(record.cancellation_committed && record.local_cancellation_event);
                        assert!(record.waiter_release);
                        assert_eq!(record.cancellation_transport_attempts, 0);
                        assert!(!record.final_delivered && !record.tombstone);
                    }
                    let sibling_record =
                        &state.terminal_records[&(sibling.request_id.clone(), sibling.generation)];
                    assert_eq!(
                        sibling_record.terminal_state,
                        ExecutionTerminalState::Failed
                    );
                    assert_eq!(
                        sibling_record.terminal_reason,
                        ExecutionTerminalReason::ConnectionLost
                    );
                    assert!(!sibling_record.local_cancellation_event);
                }
                let events = executor.take_cancellation_events();
                assert_eq!(events.len(), 2);
                for id in [101, 102] {
                    assert!(events.iter().any(|event| {
                        event.request_id == RequestId::Number(id)
                            && event.reason == ExecutionTerminalReason::CallerCancelled
                    }));
                }
                assert!(cancellation_ids(&executor).is_empty());
                assert_eq!(
                    executor.try_take_response(&mut first).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(
                    executor.try_take_response(&mut second).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(
                    executor
                        .try_take_response(&mut sibling)
                        .unwrap_err()
                        .message,
                    failure.message
                );
                // Request-local cancellation must not erase the connection's
                // real failure or allow another application write through it.
                assert_eq!(
                    executor.execute(&live, call(104)).unwrap_err().message,
                    failure.message
                );
                assert_eq!(executor.state.borrow().transport.sent.len(), 3);
                assert!(live.checkpoint().is_ok());
            }
        }

        #[test]
        fn connection_failure_never_rewrites_already_elected_terminals() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let stopped_service = Cx::for_testing();
            let mut completed = executor.execute(&originating, call(111)).unwrap();
            let mut cancelled = executor.execute(&originating, call(112)).unwrap();
            let mut sibling = executor.execute(&live, call(113)).unwrap();
            executor
                .drive_frame(&live, frame(final_response(111)))
                .unwrap();
            stopped_service.set_cancel_requested(true);
            executor.cancel(&stopped_service, &mut cancelled).unwrap();
            let cancellation_key = (cancelled.request_id.clone(), cancelled.generation);
            let cancellation_record =
                executor.state.borrow().terminal_records[&cancellation_key].clone();
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            originating.set_cancel_requested(true);
            let failure = McpError::internal_error("terminal transport loss");
            executor.fail_connection(failure.clone());
            assert_eq!(
                executor.state.borrow().terminal_records[&cancellation_key],
                cancellation_record
            );
            assert_eq!(
                executor.try_take_response(&mut completed).unwrap(),
                Some(final_response(111))
            );
            assert_eq!(
                executor.try_take_response(&mut cancelled).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(
                executor
                    .try_take_response(&mut sibling)
                    .unwrap_err()
                    .message,
                failure.message
            );
            assert!(executor.state.borrow().deferred_cancellations.is_empty());
            assert_eq!(executor.take_cancellation_events().len(), 1);
            assert!(cancellation_ids(&executor).is_empty());
            assert_eq!(executor.state.borrow().transport.sent.len(), 3);
        }

        #[test]
        fn connection_failure_respects_origin_mask_but_remains_terminal() {
            let executor = executor(ProtocolEra::Modern2026);
            let originating = Cx::for_testing();
            let mut execution = executor.execute(&originating, call(121)).unwrap();
            originating.set_cancel_requested(true);
            let failure = McpError::internal_error("lost while origin was masked");
            originating.masked(|| executor.fail_connection(failure.clone()));
            // The mask defers local cancellation, not transport failure.
            // Unmasking cannot revise the already-elected failure afterward.
            executor.fail_connection(McpError::internal_error("later observation"));
            let records = executor.terminal_records();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].terminal_state, ExecutionTerminalState::Failed);
            assert_eq!(
                records[0].terminal_reason,
                ExecutionTerminalReason::ConnectionLost
            );
            assert!(!records[0].cancellation_committed);
            assert_eq!(
                executor
                    .try_take_response(&mut execution)
                    .unwrap_err()
                    .message,
                failure.message
            );
            assert!(executor.take_cancellation_events().is_empty());
            assert!(cancellation_ids(&executor).is_empty());
        }

        #[test]
        fn connection_failure_observes_origin_deadline_without_a_service_turn() {
            use asupersync::runtime::RuntimeBuilder;
            use asupersync::time::{TimerDriverHandle, VirtualClock};
            use asupersync::{Budget, Time};

            for elapsed in [9_999_999, 10_000_000] {
                let clock = Arc::new(VirtualClock::new());
                let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
                let runtime = RuntimeBuilder::current_thread()
                    .blocking_threads(0, 0)
                    .with_timer_driver(timer)
                    .build()
                    .unwrap();
                let originating = runtime.request_cx_with_budget(
                    Budget::INFINITE.with_deadline(Time::from_nanos(10_000_000)),
                );
                let live = Cx::for_testing();
                let executor = executor(ProtocolEra::Modern2026);
                let mut execution = executor.execute(&originating, call(131)).unwrap();
                let mut sibling = executor.execute(&live, call(132)).unwrap();
                clock.advance(elapsed);
                let failure = McpError::internal_error("failure at virtual deadline");
                executor.fail_connection(failure.clone());
                let stopped = elapsed == 10_000_000;
                let error = executor.try_take_response(&mut execution).unwrap_err();
                assert_eq!(
                    error.code,
                    if stopped {
                        McpErrorCode::RequestCancelled
                    } else {
                        failure.code
                    }
                );
                assert_eq!(
                    executor
                        .try_take_response(&mut sibling)
                        .unwrap_err()
                        .message,
                    failure.message
                );
                assert_eq!(
                    executor.take_cancellation_events().len(),
                    usize::from(stopped)
                );
                assert!(cancellation_ids(&executor).is_empty());
                assert_eq!(executor.state.borrow().transport.sent.len(), 2);
                drop(execution);
                drop(sibling);
                drop(executor);
                drop(originating);
                assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
            }
        }

        #[test]
        fn cancelled_initialize_owner_never_emits_forbidden_wire_cancellation() {
            let executor = executor(ProtocolEra::Legacy2024);
            let originating = Cx::for_testing();
            let live = Cx::for_testing();
            let mut execution = executor
                .execute(
                    &originating,
                    JsonRpcRequest::new(
                        INITIALIZE,
                        Some(serde_json::json!({
                            "protocolVersion": "2024-11-05", "capabilities": {},
                            "clientInfo": {"name": "origin", "version": "1"},
                        })),
                        91_i64,
                    ),
                )
                .unwrap();
            originating.set_cancel_requested(true);
            executor.poll_timeouts_at(&live, Instant::now()).unwrap();
            assert_eq!(
                executor.try_take_response(&mut execution).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert!(cancellation_ids(&executor).is_empty());
            assert_eq!(executor.state.borrow().transport.sent.len(), 1);
        }
    }

    #[derive(Debug)]
    struct ScriptedTransport {
        received: VecDeque<Result<JsonRpcMessage, TransportError>>,
        received_frames: VecDeque<Result<ReceivedTransportFrame, TransportError>>,
        sent: Vec<JsonRpcMessage>,
        send_error: Option<std::io::ErrorKind>,
        io_calls: [usize; 3],
    }

    fn external_executor() -> RequestExecutor<ScriptedTransport> {
        RequestExecutor::with_external_driver(
            ScriptedTransport::new([]),
            ProtocolEra::Modern2026,
            fastmcp_transport::Codec::new(),
        )
    }

    impl ScriptedTransport {
        fn new(received: impl IntoIterator<Item = Result<JsonRpcMessage, TransportError>>) -> Self {
            Self {
                received: received.into_iter().collect(),
                received_frames: VecDeque::new(),
                sent: Vec::new(),
                send_error: None,
                io_calls: [0; 3],
            }
        }

        fn with_source_frames(
            received_frames: impl IntoIterator<Item = Result<ReceivedTransportFrame, TransportError>>,
        ) -> Self {
            Self {
                received: VecDeque::new(),
                received_frames: received_frames.into_iter().collect(),
                sent: Vec::new(),
                send_error: None,
                io_calls: [0; 3],
            }
        }
    }

    impl Transport for ScriptedTransport {
        fn send(&mut self, _cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
            self.io_calls[0] += 1;
            if let Some(kind) = self.send_error {
                return Err(TransportError::Io(std::io::Error::from(kind)));
            }
            self.sent.push(message.clone());
            Ok(())
        }

        fn send_with_commit_status(
            &mut self,
            cx: &Cx,
            message: &JsonRpcMessage,
        ) -> Result<(), TransportSendError> {
            // The scripted refusal occurs before insertion into sent.
            self.send(cx, message).map_err(|error| match error {
                TransportError::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    TransportSendError::BackpressureBeforeCommit(error)
                }
                error => TransportSendError::Uncertain(error),
            })
        }

        fn recv(&mut self, _cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
            self.io_calls[1] += 1;
            self.received
                .pop_front()
                .unwrap_or(Err(TransportError::Closed))
        }

        fn close(&mut self, _cx: &Cx) -> Result<(), TransportError> {
            self.io_calls[2] += 1;
            Ok(())
        }
    }

    fn receive_scripted_source_frame(
        transport: &mut ScriptedTransport,
        _cx: &Cx,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        transport
            .received_frames
            .pop_front()
            .unwrap_or(Err(TransportError::Closed))
    }

    mod notification_publication {
        use super::*;

        fn notification() -> JsonRpcRequest {
            JsonRpcRequest::notification("example/changed", Some(serde_json::json!({"value": 7})))
        }

        #[test]
        fn notification_uses_no_request_slot_or_correlation_even_at_capacity() {
            let cx = Cx::for_testing();
            let mut executor = RequestExecutor::with_protocol_era(
                ScriptedTransport::new([]),
                ProtocolEra::Modern2026,
            );
            executor.max_in_flight = 1;
            executor.max_correlations = 1;
            let owner = executor.execute(&cx, request(1)).unwrap();
            let before = OperatorSnapshot::capture(&executor).unwrap();
            let generation = executor.state.borrow().next_generation;
            assert!(before.requests().is_saturated());
            assert!(before.correlations().is_saturated());

            executor.send_notification(&cx, notification()).unwrap();
            let after = OperatorSnapshot::capture(&executor).unwrap();
            assert_eq!(after.contributor(), before.contributor());
            let state = executor.state.borrow();
            assert_eq!(state.next_generation, generation);
            assert_eq!(state.transport.io_calls, [2, 0, 0]);
            let JsonRpcMessage::Request(sent) = &state.transport.sent[1] else {
                panic!("notification must retain its JSON-RPC envelope");
            };
            assert!(sent.id.is_none());
            assert_eq!(sent.method, "example/changed");
            drop(state);
            drop(owner);
        }

        #[test]
        fn notification_services_retired_owners_before_application_publication() {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::with_protocol_era(
                ScriptedTransport::new([]),
                ProtocolEra::Modern2026,
            );
            let owner = executor.execute(&cx, request(1)).unwrap();
            drop(owner);
            assert_eq!(executor.state.borrow().deferred_control_count(), 1);
            executor.send_notification(&cx, notification()).unwrap();
            let state = executor.state.borrow();
            assert!(state.pending.is_empty());
            assert_eq!(state.next_generation, 1);
            assert_eq!(state.transport.sent.len(), 3);
            let methods = state
                .transport
                .sent
                .iter()
                .map(|message| match message {
                    JsonRpcMessage::Request(request) => request.method.as_str(),
                    _ => panic!("only application requests and controls are sent"),
                })
                .collect::<Vec<_>>();
            assert_eq!(
                methods,
                [TOOLS_CALL, "notifications/cancelled", "example/changed"]
            );
        }

        #[test]
        fn refused_notification_performs_no_transport_activity() {
            for refusal in [
                "legacy",
                "cancelled",
                "request-id",
                "wrong-writer",
                "closed",
            ] {
                let cx = Cx::for_testing();
                let executor = if refusal == "wrong-writer" {
                    external_executor()
                } else {
                    RequestExecutor::with_protocol_era(
                        ScriptedTransport::new([]),
                        if refusal == "legacy" {
                            ProtocolEra::Legacy2024
                        } else {
                            ProtocolEra::Modern2026
                        },
                    )
                };
                let mut value = notification();
                match refusal {
                    "cancelled" => cx.set_cancel_requested(true),
                    "request-id" => value.id = Some(RequestId::Number(7)),
                    "closed" => executor.stop_connection(McpError::internal_error("owner stopped")),
                    _ => {}
                }
                assert!(executor.send_notification(&cx, value).is_err(), "{refusal}");
                let state = executor.state.borrow();
                assert_eq!(state.transport.io_calls, [0, 0, 0], "{refusal}");
                assert_eq!(state.next_generation, 0);
                assert!(state.pending.is_empty());
                assert!(state.completed.is_empty());
                assert!(state.tombstones.is_empty());
            }
        }

        #[test]
        fn uncertain_notification_send_retires_waiters_but_unsent_backpressure_does_not() {
            for kind in [
                std::io::ErrorKind::WouldBlock,
                std::io::ErrorKind::BrokenPipe,
            ] {
                let cx = Cx::for_testing();
                let executor = RequestExecutor::with_protocol_era(
                    ScriptedTransport::new([]),
                    ProtocolEra::Modern2026,
                );
                let mut owner = executor.execute(&cx, request(1)).unwrap();
                executor.state.borrow_mut().transport.send_error = Some(kind);
                assert!(executor.send_notification(&cx, notification()).is_err());
                assert_eq!(executor.state.borrow().next_generation, 1);
                assert_eq!(executor.state.borrow().transport.io_calls, [2, 0, 0]);
                if kind == std::io::ErrorKind::WouldBlock {
                    assert!(executor.terminal_error().is_none());
                    assert!(executor.try_take_response(&mut owner).unwrap().is_none());
                    executor.state.borrow_mut().transport.send_error = None;
                    executor.send_notification(&cx, notification()).unwrap();
                    assert_eq!(executor.pending_records().len(), 1);
                } else {
                    assert!(executor.terminal_error().is_some());
                    assert!(executor.try_take_response(&mut owner).is_err());
                    assert!(executor.pending_records().is_empty());
                    assert!(executor.send_notification(&cx, notification()).is_err());
                    assert_eq!(executor.state.borrow().transport.io_calls, [2, 0, 0]);
                }
            }
        }

        #[test]
        fn external_notification_defers_to_controls_and_checks_current_cancellation() {
            let cx = Cx::for_testing();
            let cancellation = McpRequestCancellation::new();
            let executor = external_executor();
            let owner = executor
                .execute_external(
                    &cx,
                    &cancellation,
                    request(1),
                    RequestTimeoutPolicy::default(),
                    |_| Ok(()),
                )
                .unwrap()
                .break_value()
                .unwrap();
            drop(owner);
            let published = Cell::new(false);
            assert!(
                executor
                    .send_external_notification(&cx, &cancellation, notification(), |_| {
                        published.set(true);
                        Ok(())
                    })
                    .unwrap()
                    .is_continue()
            );
            assert!(!published.get());
            assert!(
                executor
                    .commit_external_control(|message| {
                        let JsonRpcMessage::Request(control) = message else {
                            panic!("cancellation control must precede application data");
                        };
                        assert_eq!(control.method, "notifications/cancelled");
                        Ok(())
                    })
                    .unwrap()
            );
            assert!(
                executor
                    .send_external_notification(&cx, &cancellation, notification(), |_| {
                        published.set(true);
                        Ok(())
                    })
                    .unwrap()
                    .is_break()
            );
            assert!(published.get());
            assert_eq!(executor.state.borrow().next_generation, 1);
            assert_eq!(executor.state.borrow().transport.io_calls, [0, 0, 0]);

            let stopped = McpRequestCancellation::new();
            assert!(stopped.cancel());
            published.set(false);
            assert!(
                executor
                    .send_external_notification(&cx, &stopped, notification(), |_| {
                        published.set(true);
                        Ok(())
                    })
                    .is_err()
            );
            assert!(!published.get());
        }
    }

    mod operator_observations {
        use super::*;
        use fastmcp_core::{OperatorLifecycle, OperatorReadiness, OperatorReason};

        fn call(id: i64) -> Request {
            JsonRpcRequest::new(
                TOOLS_CALL,
                Some(serde_json::json!({"name": "operator_probe", "arguments": {}})),
                id,
            )
        }

        fn final_response(era: ProtocolEra, id: i64) -> JsonRpcResponse {
            let mut result = serde_json::json!({"content": [], "isError": false});
            if era == ProtocolEra::Modern2026 {
                result["resultType"] = serde_json::json!("complete");
            }
            JsonRpcResponse::success(RequestId::Number(id), result)
        }

        #[test]
        fn operator_snapshot_tracks_real_admission_and_final_retention_without_io() {
            let cx = Cx::for_testing();
            for era in [ProtocolEra::Modern2026, ProtocolEra::Legacy2024] {
                let response = final_response(era, 1);
                let mut executor = RequestExecutor::with_protocol_era(
                    ScriptedTransport::new([Ok(JsonRpcMessage::Response(response.clone()))]),
                    era,
                );
                executor.max_in_flight = 1;
                executor.max_correlations = 2;
                let observer = executor.clone();
                // Exercise type inference and the exported named type through
                // the public capture API, not a hand-constructed snapshot.
                let initial: OperatorExecutorSnapshot =
                    OperatorSnapshot::capture(&observer).unwrap();
                assert_eq!(initial.readiness(), OperatorReadiness::Ready);
                assert_eq!(initial.requests().in_use(), 0);
                assert_eq!(initial.correlations().in_use(), 0);
                assert_eq!(initial.requests().limit, 1);
                assert_eq!(initial.correlations().limit, 2);
                assert_eq!(
                    initial.profile(),
                    match era {
                        ProtocolEra::Modern2026 => OperatorProfile::Modern,
                        ProtocolEra::Legacy2024 => OperatorProfile::Legacy2024,
                    }
                );

                let mut execution = executor.execute(&cx, call(1)).unwrap();
                let pending = OperatorSnapshot::capture(&observer).unwrap();
                assert_eq!(pending.requests().pending, 1);
                assert!(pending.requests().is_saturated());
                assert_eq!(pending.correlations().pending, 1);
                assert!(!pending.correlations().is_saturated());
                assert_eq!(pending.readiness(), OperatorReadiness::Ready);
                assert_eq!(
                    pending.reasons(),
                    &[None, Some(OperatorReason::RequestCapacitySaturated), None]
                );
                assert!(executor.execute(&cx, call(2)).is_err());
                assert_eq!(executor.state.borrow().transport.io_calls, [1, 0, 0]);
                assert_eq!(
                    OperatorSnapshot::capture(&observer).unwrap().contributor(),
                    pending.contributor()
                );

                executor.drive(&cx).unwrap();
                let completed = OperatorSnapshot::capture(&observer).unwrap();
                assert_eq!(completed.requests().in_use(), 0);
                assert_eq!(completed.correlations().pending, 0);
                assert_eq!(completed.correlations().tombstones, 1);
                assert_eq!(completed.correlations().retained_terminals, 1);
                assert!(completed.correlations().is_saturated());
                assert_eq!(completed.readiness(), OperatorReadiness::Ready);
                assert_eq!(
                    completed.reasons(),
                    &[
                        None,
                        None,
                        Some(OperatorReason::CorrelationCapacitySaturated)
                    ]
                );
                assert!(executor.execute(&cx, call(2)).is_err());
                assert_eq!(executor.state.borrow().transport.io_calls, [1, 1, 0]);
                assert_eq!(
                    executor.try_take_response(&mut execution).unwrap(),
                    Some(response)
                );
                let consumed = OperatorSnapshot::capture(&observer).unwrap();
                assert_eq!(consumed.correlations().retained_terminals, 0);
                assert_eq!(consumed.correlations().in_use(), 1);
                assert!(!consumed.correlations().is_saturated());

                // Capture is observational even when ordinary maintenance
                // could retire an expired correlation and free its charge.
                executor
                    .state
                    .borrow_mut()
                    .tombstones
                    .get_mut(&RequestId::Number(1).correlation_key().unwrap())
                    .unwrap()
                    .expires_at = Instant::now();
                assert_eq!(
                    OperatorSnapshot::capture(&observer).unwrap().correlations(),
                    consumed.correlations()
                );
                let replacement = executor.execute(&cx, call(2)).unwrap();
                let admitted = OperatorSnapshot::capture(&observer).unwrap();
                assert_eq!(admitted.correlations().tombstones, 0);
                assert_eq!(admitted.correlations().pending, 1);
                assert_eq!(
                    admitted.configuration_generation(),
                    initial.configuration_generation()
                );
                assert!(admitted.captured_at() >= initial.captured_at());
                assert_eq!(executor.state.borrow().transport.io_calls, [2, 1, 0]);
                drop(replacement);
                executor.shutdown(&cx).unwrap();
            }
        }

        #[test]
        fn operator_snapshot_charges_deferred_controls_until_real_service() {
            let cx = Cx::for_testing();
            let mut executor = RequestExecutor::with_protocol_era(
                ScriptedTransport::new([]),
                ProtocolEra::Modern2026,
            );
            executor.max_in_flight = 1;
            let abandoned = executor.execute(&cx, call(1)).unwrap();
            drop(abandoned);
            let queued = OperatorSnapshot::capture(&executor).unwrap();
            assert_eq!(queued.requests().pending, 0);
            assert_eq!(queued.requests().deferred_controls, 1);
            assert!(queued.requests().is_saturated());
            assert_eq!(queued.readiness(), OperatorReadiness::Ready);
            assert_eq!(queued.correlations().tombstones, 1);
            assert_eq!(queued.correlations().retained_terminals, 0);
            assert_eq!(executor.state.borrow().transport.io_calls, [1, 0, 0]);

            let replacement = executor.execute(&cx, call(2)).unwrap();
            let serviced = OperatorSnapshot::capture(&executor).unwrap();
            assert_eq!(serviced.requests().pending, 1);
            assert_eq!(serviced.requests().deferred_controls, 0);
            assert_eq!(serviced.correlations().in_use(), 2);
            assert_eq!(executor.state.borrow().transport.io_calls, [3, 0, 0]);
            drop(replacement);
            executor.shutdown(&cx).unwrap();
        }

        #[test]
        fn operator_snapshot_failure_is_terminal_and_sanitized() {
            let cx = Cx::for_testing();
            for failed in [false, true] {
                let received = if failed {
                    Err(TransportError::Io(std::io::Error::other(
                        "private-operator-peer-error-canary",
                    )))
                } else {
                    Ok(JsonRpcMessage::Response(final_response(
                        ProtocolEra::Modern2026,
                        1,
                    )))
                };
                let executor = RequestExecutor::with_protocol_era(
                    ScriptedTransport::new([received]),
                    ProtocolEra::Modern2026,
                );
                let mut execution = executor.execute(&cx, call(1)).unwrap();
                assert_eq!(
                    OperatorSnapshot::capture(&executor).unwrap().readiness(),
                    OperatorReadiness::Ready
                );
                assert_eq!(executor.drive(&cx).is_err(), failed);
                let snapshot = OperatorSnapshot::capture(&executor).unwrap();
                assert_eq!(snapshot.requests().in_use(), 0);
                assert_eq!(snapshot.correlations().retained_terminals, 1);
                assert_eq!(snapshot.correlations().tombstones, usize::from(!failed));
                assert_eq!(
                    snapshot.readiness(),
                    if failed {
                        OperatorReadiness::NotReady
                    } else {
                        OperatorReadiness::Ready
                    }
                );
                assert_eq!(
                    snapshot.reasons()[0],
                    failed.then_some(OperatorReason::ExecutorFailed)
                );
                assert!(!format!("{snapshot:?}").contains("private-operator-peer-error-canary"));
                assert_eq!(executor.state.borrow().transport.io_calls, [1, 1, 0]);
                assert_eq!(executor.try_take_response(&mut execution).is_err(), failed);
                let replacement = executor.execute(&cx, call(2));
                assert_eq!(replacement.is_err(), failed);
                assert_eq!(
                    executor.state.borrow().transport.io_calls,
                    [if failed { 1 } else { 2 }, 1, 0]
                );
                drop(replacement);
                executor.shutdown(&cx).unwrap();
                let stopped = OperatorSnapshot::capture(&executor).unwrap();
                assert_eq!(stopped.lifecycle(), OperatorLifecycle::Stopped);
                assert_eq!(stopped.readiness(), OperatorReadiness::NotReady);
                assert_eq!(
                    stopped.reasons()[0],
                    Some(if failed {
                        OperatorReason::ExecutorFailed
                    } else {
                        OperatorReason::ExecutorStopped
                    })
                );
            }
        }

        #[test]
        fn operator_snapshot_shutdown_stays_stopped_across_retained_clones() {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::with_protocol_era(
                ScriptedTransport::new([Ok(JsonRpcMessage::Response(final_response(
                    ProtocolEra::Modern2026,
                    1,
                )))]),
                ProtocolEra::Modern2026,
            );
            let observer = executor.clone();
            let initial = OperatorSnapshot::capture(&observer).unwrap();
            let mut execution = executor.execute(&cx, call(1)).unwrap();
            executor.shutdown(&cx).unwrap();
            drop(executor);
            let stopped = OperatorSnapshot::capture(&observer).unwrap();
            assert_eq!(stopped.lifecycle(), OperatorLifecycle::Stopped);
            assert_eq!(stopped.readiness(), OperatorReadiness::NotReady);
            assert_eq!(stopped.reasons()[0], Some(OperatorReason::ExecutorStopped));
            assert_eq!(stopped.requests().in_use(), 0);
            assert_eq!(stopped.correlations().retained_terminals, 1);
            assert_eq!(
                stopped.configuration_generation(),
                initial.configuration_generation()
            );
            assert_eq!(observer.state.borrow().transport.io_calls, [2, 0, 1]);
            assert_eq!(observer.state.borrow().transport.received.len(), 1);
            assert!(observer.try_take_response(&mut execution).is_err());
            assert!(observer.execute(&cx, call(2)).is_err());
            observer.shutdown(&cx).unwrap();
            assert_eq!(
                OperatorSnapshot::capture(&observer).unwrap().readiness(),
                OperatorReadiness::NotReady
            );
            assert_eq!(observer.state.borrow().transport.io_calls, [2, 0, 1]);
        }

        #[test]
        fn operator_snapshot_owner_stop_preserves_waiters_and_prior_failure_without_io() {
            let cx = Cx::for_testing();
            for failed in [false, true] {
                let executor = RequestExecutor::with_protocol_era(
                    ScriptedTransport::new([Err(TransportError::Io(std::io::Error::other(
                        "private-operator-prior-failure-canary",
                    )))]),
                    ProtocolEra::Modern2026,
                );
                let mut execution = executor.execute(&cx, call(1)).unwrap();
                let stopped_error = McpError::internal_error("private-operator-owner-stop-canary");
                let expected = if failed {
                    executor.drive(&cx).unwrap_err()
                } else {
                    stopped_error.clone()
                };
                let io_before = executor.state.borrow().transport.io_calls;
                executor.stop_connection(stopped_error);
                let snapshot = OperatorSnapshot::capture(&executor).unwrap();
                assert_eq!(snapshot.lifecycle(), OperatorLifecycle::Stopped);
                assert_eq!(snapshot.readiness(), OperatorReadiness::NotReady);
                assert_eq!(
                    snapshot.reasons()[0],
                    Some(if failed {
                        OperatorReason::ExecutorFailed
                    } else {
                        OperatorReason::ExecutorStopped
                    })
                );
                assert_eq!(snapshot.requests().in_use(), 0);
                assert_eq!(snapshot.correlations().retained_terminals, 1);
                assert!(!format!("{snapshot:?}").contains("private-operator-"));
                assert_eq!(executor.state.borrow().transport.io_calls, io_before);
                assert_eq!(
                    executor.terminal_records()[0].terminal_reason,
                    ExecutionTerminalReason::ConnectionLost
                );
                let error = executor.try_take_response(&mut execution).unwrap_err();
                assert_eq!(error.code, expected.code);
                assert_eq!(error.message, expected.message);
                assert!(executor.execute(&cx, call(2)).is_err());
                assert_eq!(executor.state.borrow().transport.io_calls, io_before);
                // An observation-only stop cannot consume the actual cleanup
                // owner's one permitted transport-close attempt.
                executor.shutdown(&cx).unwrap();
                assert_eq!(executor.state.borrow().transport.io_calls[2], 1);
            }
        }

        #[test]
        fn operator_snapshot_busy_and_unique_peer_values_have_no_side_effects() {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::with_protocol_era(
                ScriptedTransport::new([]),
                ProtocolEra::Modern2026,
            );
            let mut owners = Vec::new();
            for index in 0..64 {
                let request = JsonRpcRequest::new(
                    format!("private-operator-method-{index}"),
                    Some(serde_json::json!({"token": format!("private-operator-payload-{index}")})),
                    RequestId::String(format!("private-operator-id-{index}")),
                );
                owners.push(executor.execute(&cx, request).unwrap());
                let state = executor.state.borrow();
                assert_eq!(
                    OperatorSnapshot::capture(&executor),
                    Err(OperatorSnapshotError::Busy)
                );
                assert_eq!(state.transport.io_calls, [owners.len(), 0, 0]);
                assert_eq!(state.pending.len(), owners.len());
                drop(state);
                let source: &dyn OperatorSnapshotSource<OperatorExecutorCapacity> = &executor;
                let snapshot = OperatorSnapshot::capture(source).unwrap();
                assert_eq!(snapshot.requests().pending, owners.len());
                assert_eq!(snapshot.correlations().pending, owners.len());
                assert_eq!(snapshot.reasons(), &[None, None, None]);
                let rendered = format!("{snapshot:?}");
                assert!(!rendered.contains("private-operator-"));
                assert!(
                    rendered.len() < 1_024,
                    "fixed-cardinality observation grew with peer identities"
                );
                assert_eq!(
                    executor.state.borrow().transport.io_calls,
                    [owners.len(), 0, 0]
                );
            }
            executor.shutdown(&cx).unwrap();
        }

        #[test]
        fn operator_snapshot_structural_limits_match_admission_refusal() {
            let cx = Cx::for_testing();
            for (requests, correlations, reason) in [
                (0, 2, OperatorReason::RequestCapacityDisabled),
                (1, 0, OperatorReason::CorrelationCapacityDisabled),
            ] {
                let mut executor = RequestExecutor::new(ScriptedTransport::new([]));
                executor.max_in_flight = requests;
                executor.max_correlations = correlations;
                let snapshot = OperatorSnapshot::capture(&executor).unwrap();
                assert_eq!(snapshot.readiness(), OperatorReadiness::NotReady);
                assert_eq!(snapshot.reasons()[0], Some(reason));
                assert!(executor.execute(&cx, call(1)).is_err());
                assert_eq!(executor.state.borrow().transport.io_calls, [0, 0, 0]);
            }
            let executor = RequestExecutor::new(ScriptedTransport::new([]));
            executor.state.borrow_mut().next_generation = u64::MAX;
            let exhausted = OperatorSnapshot::capture(&executor).unwrap();
            assert_eq!(exhausted.readiness(), OperatorReadiness::NotReady);
            assert_eq!(
                exhausted.reasons()[0],
                Some(OperatorReason::ExecutorGenerationExhausted)
            );
            assert!(executor.execute(&cx, call(1)).is_err());
            assert_eq!(executor.state.borrow().transport.io_calls, [0, 0, 0]);
        }

        #[test]
        fn operator_snapshot_generation_exhaustion_does_not_disable_execution() {
            let next = AtomicU64::new(u64::MAX - 1);
            assert_eq!(reserve_operator_generation(&next), Some(u64::MAX - 1));
            assert_eq!(reserve_operator_generation(&next), None);
            assert_eq!(reserve_operator_generation(&next), None);
            assert_eq!(next.load(Ordering::Relaxed), u64::MAX);

            let executor = RequestExecutor::new(ScriptedTransport::new([]));
            let independent = RequestExecutor::new(ScriptedTransport::new([]));
            assert_ne!(
                OperatorSnapshot::capture(&executor)
                    .unwrap()
                    .configuration_generation(),
                OperatorSnapshot::capture(&independent)
                    .unwrap()
                    .configuration_generation()
            );
            executor.state.borrow_mut().operator_generation = None;
            assert_eq!(
                OperatorSnapshot::capture(&executor),
                Err(OperatorSnapshotError::GenerationExhausted)
            );
            let cx = Cx::for_testing();
            let execution = executor.execute(&cx, call(1)).unwrap();
            assert_eq!(executor.state.borrow().transport.io_calls, [1, 0, 0]);
            drop(execution);
            executor.shutdown(&cx).unwrap();
        }

        #[test]
        fn operator_snapshot_poisoned_state_has_only_a_fixed_error() {
            let executor = RequestExecutor::new(ScriptedTransport::new([]));
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _state = executor.state.borrow_mut();
                panic!("private-operator-panic-canary");
            }));
            assert!(panic.is_err());
            let error = OperatorSnapshot::capture(&executor).unwrap_err();
            assert_eq!(error, OperatorSnapshotError::Poisoned);
            assert!(!error.to_string().contains("private-operator-panic-canary"));
        }
    }

    mod execution_identity {
        use super::*;

        type Executor = RequestExecutor<ScriptedTransport>;
        type Execution = RequestExecution<ScriptedTransport>;

        fn executor(era: ProtocolEra) -> Executor {
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), era)
        }

        fn request_with_id(id: RequestId) -> Request {
            let mut value = request(7);
            value.id = Some(id);
            value
        }

        fn retired_response(id: RequestId) -> JsonRpcResponse {
            // An error envelope is valid in both eras, independently of the
            // method-specific success schema. This test concerns ownership.
            JsonRpcResponse::error(
                Some(id),
                fastmcp_protocol::JsonRpcError {
                    code: (-32603).into(),
                    message: "retired execution".to_owned(),
                    data: None,
                },
            )
        }

        fn retire_and_expire(executor: &Executor, cx: &Cx, old: &Execution) {
            executor
                .route_response_with_raw_result(cx, retired_response(old.request_id.clone()), None)
                .unwrap();
            let now = Instant::now();
            let mut state = executor.state.borrow_mut();
            let key = old.request_id.correlation_key().unwrap();
            // Simulate the retention deadline, not a different ID allocator:
            // run the real pruning paths while keeping the old handle alive.
            state.tombstones.get_mut(&key).unwrap().expires_at = now;
            state
                .terminal_retention
                .get_mut(&(old.request_id.clone(), old.generation))
                .unwrap()
                .expires_at = now;
            state.prune_tombstones(now);
            state.prune_retained_terminals(now);
            assert!(!state.tombstones.contains_key(&key));
            assert!(
                !state
                    .completed
                    .contains_key(&(old.request_id.clone(), old.generation))
            );
        }

        fn cancellation_ids(executor: &Executor) -> Vec<RequestId> {
            executor
                .state
                .borrow()
                .transport
                .sent
                .iter()
                .filter_map(|message| {
                    let JsonRpcMessage::Request(request) = message else {
                        return None;
                    };
                    if request.method != "notifications/cancelled" {
                        return None;
                    }
                    assert!(request.id.is_none());
                    Some(
                        serde_json::from_value(
                            request.params.as_ref().unwrap()["requestId"].clone(),
                        )
                        .unwrap(),
                    )
                })
                .collect()
        }

        #[test]
        fn retired_cancel_cannot_target_a_reused_id_or_numeric_alias() {
            for era in [ProtocolEra::Legacy2024, ProtocolEra::Modern2026] {
                for (old_id, new_id) in [
                    (RequestId::Number(7), RequestId::Number(7)),
                    (RequestId::Number(7), RequestId::Integer("7e0".to_owned())),
                    (
                        RequestId::String("same-id".to_owned()),
                        RequestId::String("same-id".to_owned()),
                    ),
                ] {
                    for stopped_service in [false, true] {
                        let executor = executor(era);
                        let cx = Cx::for_testing();
                        let service = Cx::for_testing();
                        let mut old = executor
                            .execute(&cx, request_with_id(old_id.clone()))
                            .unwrap();
                        retire_and_expire(&executor, &cx, &old);
                        let mut current = executor
                            .execute(&cx, request_with_id(new_id.clone()))
                            .unwrap();
                        assert_ne!(old.generation(), current.generation());
                        if stopped_service {
                            service.set_cancel_requested(true);
                        }
                        executor.clone().cancel(&service, &mut old).unwrap();
                        assert!(executor.try_take_response(&mut current).unwrap().is_none());
                        assert_eq!(executor.pending_records().len(), 1);
                        assert_eq!(
                            executor.pending_records()[0].execution_generation,
                            current.generation()
                        );
                        assert!(cancellation_ids(&executor).is_empty());
                        assert!(executor.take_cancellation_events().is_empty());
                        assert!(executor.state.borrow().deferred_cancellations.is_empty());
                        // The exact current handle still has its authority,
                        // including when its ID is a numeric spelling alias.
                        executor.clone().cancel(&cx, &mut current).unwrap();
                        let controls = cancellation_ids(&executor);
                        assert_eq!(controls.len(), 1);
                        assert!(controls[0].correlates_with(&new_id));
                        assert_eq!(
                            executor.try_take_response(&mut current).unwrap_err().code,
                            McpErrorCode::RequestCancelled
                        );
                    }
                }
            }
        }

        fn listen(id: RequestId) -> Request {
            JsonRpcRequest::new(
                SUBSCRIPTIONS_LISTEN,
                Some(serde_json::json!({
                    "_meta": fastmcp_protocol::FinalRequestMeta::new(
                        fastmcp_protocol::ClientCapabilities::default()
                    ),
                    "notifications": {"toolsListChanged": true},
                })),
                id,
            )
        }

        #[test]
        fn retired_teardown_cannot_cancel_a_new_subscription_with_the_same_id() {
            for old_was_subscription in [false, true] {
                let executor = executor(ProtocolEra::Modern2026);
                let cx = Cx::for_testing();
                let id = RequestId::Number(17);
                let prior = if old_was_subscription {
                    listen(id.clone())
                } else {
                    request_with_id(id.clone())
                };
                let mut old = executor.execute(&cx, prior).unwrap();
                retire_and_expire(&executor, &cx, &old);
                let mut current = executor
                    .execute_subscription_with_retained_lifetime(
                        &cx,
                        listen(id),
                        SubscriptionTimeoutPolicy::default(),
                        None,
                        None,
                    )
                    .unwrap();
                assert_eq!(
                    executor
                        .accept_subscription_teardown(&cx, &mut old)
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidRequest
                );
                assert!(executor.try_take_response(&mut current).unwrap().is_none());
                assert_eq!(
                    executor.pending_records()[0].execution_generation,
                    current.generation()
                );
                assert!(executor.take_cancellation_events().is_empty());
                executor
                    .accept_subscription_teardown(&cx, &mut current)
                    .unwrap();
                assert_eq!(
                    executor.try_take_response(&mut current).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert!(
                    cancellation_ids(&executor).is_empty(),
                    "peer teardown must not echo a control"
                );
            }
        }

        #[test]
        fn stale_wait_turn_cannot_read_or_cancel_the_replacement_execution() {
            for stopped_service in [false, true] {
                let executor = executor(ProtocolEra::Legacy2024);
                let cx = Cx::for_testing();
                let service = Cx::for_testing();
                let old = executor.execute(&cx, request(27)).unwrap();
                retire_and_expire(&executor, &cx, &old);
                let mut current = executor.execute(&cx, request(27)).unwrap();
                let response = retired_response(current.request_id.clone());
                executor
                    .state
                    .borrow_mut()
                    .transport
                    .received
                    .push_back(Ok(JsonRpcMessage::Response(response.clone())));
                if stopped_service {
                    service.set_cancel_requested(true);
                }
                // Model the unlock/relock boundary inside wait_for_terminal:
                // its remembered owner was retired before this drive acquired
                // the shared state. No ten-minute sleep or unsafe race needed.
                assert!(
                    executor
                        .drive_for_owner(
                            &ExecutionTurn::new(&service),
                            Some((&old.request_id, old.generation)),
                        )
                        .is_err()
                );
                assert_eq!(executor.state.borrow().transport.received.len(), 1);
                assert!(cancellation_ids(&executor).is_empty());
                assert!(executor.state.borrow().deferred_cancellations.is_empty());
                assert!(executor.terminal_error().is_none());
                assert_eq!(executor.clone().wait(&cx, &mut current).unwrap(), response);
            }
        }

        fn response_frame(response: &JsonRpcResponse) -> ReceivedTransportFrame {
            ReceivedTransportFrame::admit(serde_json::to_vec(response).unwrap()).unwrap()
        }

        #[test]
        fn stale_waiter_refusal_does_not_claim_the_external_drivers_ingress() {
            for era in [ProtocolEra::Legacy2024, ProtocolEra::Modern2026] {
                for stopped_service in [false, true] {
                    let executor = executor(era);
                    let cx = Cx::for_testing();
                    let service = Cx::for_testing();
                    let old = executor.execute(&cx, request(37)).unwrap();
                    retire_and_expire(&executor, &cx, &old);
                    let mut current = executor.execute(&cx, request(37)).unwrap();
                    let response = retired_response(current.request_id.clone());
                    executor
                        .state
                        .borrow_mut()
                        .transport
                        .received
                        .push_back(Ok(JsonRpcMessage::Response(response.clone())));
                    if stopped_service {
                        service.set_cancel_requested(true);
                    }
                    assert!(
                        executor
                            .drive_for_owner(
                                &ExecutionTurn::new(&service),
                                Some((&old.request_id, old.generation)),
                            )
                            .is_err()
                    );
                    assert_eq!(
                        executor.state.borrow().ingress_owner,
                        IngressOwner::Unclaimed
                    );
                    assert_eq!(executor.state.borrow().transport.received.len(), 1);
                    assert!(cancellation_ids(&executor).is_empty());
                    // No reset, fresh executor or replacement connection is
                    // used: the actual external driver must still be able to
                    // claim ingress and complete this replacement request.
                    executor
                        .drive_frame(&cx, response_frame(&response))
                        .unwrap();
                    assert_eq!(
                        executor.state.borrow().ingress_owner,
                        IngressOwner::ExternalDriver
                    );
                    assert_eq!(
                        executor.try_take_response(&mut current).unwrap(),
                        Some(response)
                    );
                    assert_eq!(executor.state.borrow().transport.received.len(), 1);
                }
            }
        }

        #[test]
        fn timeout_reconciliation_without_a_read_preserves_unclaimed_ingress() {
            let executor = executor(ProtocolEra::Modern2026);
            let cx = Cx::for_testing();
            let mut expired = executor.execute(&cx, request(47)).unwrap();
            let mut sibling = executor.execute(&cx, request(48)).unwrap();
            let response = retired_response(sibling.request_id.clone());
            {
                let mut state = executor.state.borrow_mut();
                state
                    .pending
                    .get_mut(&expired.request_id.correlation_key().unwrap())
                    .unwrap()
                    .record
                    .idle_deadline = Instant::now();
                state
                    .transport
                    .received
                    .push_back(Ok(JsonRpcMessage::Response(response.clone())));
            }
            executor
                .drive_for_owner(
                    &ExecutionTurn::new(&cx),
                    Some((&expired.request_id, expired.generation)),
                )
                .unwrap();
            assert_eq!(
                executor.state.borrow().ingress_owner,
                IngressOwner::Unclaimed
            );
            assert_eq!(executor.state.borrow().transport.received.len(), 1);
            assert_eq!(
                executor.try_take_response(&mut expired).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(47)]);
            executor
                .drive_frame(&cx, response_frame(&response))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut sibling).unwrap(),
                Some(response)
            );
            assert!(executor.terminal_error().is_none());
        }

        #[test]
        fn existing_external_mode_refuses_self_reader_before_deferred_control_effects() {
            let executor = executor(ProtocolEra::Modern2026);
            let cx = Cx::for_testing();
            let mut completed = executor.execute(&cx, request(57)).unwrap();
            let response = retired_response(completed.request_id.clone());
            executor
                .drive_frame(&cx, response_frame(&response))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut completed).unwrap(),
                Some(response)
            );
            let mut active = executor.execute(&cx, request(58)).unwrap();
            let abandoned = executor.execute(&cx, request(59)).unwrap();
            drop(abandoned);
            let sent = executor.state.borrow().transport.sent.len();
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            assert_eq!(
                executor
                    .drive_for_owner(
                        &ExecutionTurn::new(&cx),
                        Some((&active.request_id, active.generation)),
                    )
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );
            // Moving the mutating claim later must not move the incompatible
            // mode refusal after a maintenance write. The original external
            // driver retains sole authority to service these queued controls.
            assert_eq!(executor.state.borrow().transport.sent.len(), sent);
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            assert_eq!(
                executor.state.borrow().ingress_owner,
                IngressOwner::ExternalDriver
            );
            assert!(executor.try_take_response(&mut active).unwrap().is_none());
            let response = retired_response(active.request_id.clone());
            executor
                .drive_frame(&cx, response_frame(&response))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut active).unwrap(),
                Some(response)
            );
            assert!(executor.state.borrow().deferred_cancellations.is_empty());
            assert_eq!(cancellation_ids(&executor), vec![RequestId::Number(59)]);
        }

        #[cfg(feature = "tasks")]
        mod foreign_subscription {
            use super::*;

            fn subscribed(cx: &Cx, task: &str) -> (Executor, Execution) {
                let executor = executor(ProtocolEra::Modern2026);
                let task_id = TaskId::parse(task).unwrap();
                let execution = executor
                    .execute_tasks_subscription(cx, tasks_subscription_request(73, &task_id))
                    .unwrap();
                executor
                    .drive_frame(
                        cx,
                        source_frame(tasks_subscription_acknowledgement(73, &task_id)),
                    )
                    .unwrap();
                executor
                    .drive_frame(cx, source_frame(tasks_status_notification(73, &task_id)))
                    .unwrap();
                (executor, execution)
            }

            fn assert_live_subscription(executor: &Executor, execution: &Execution, task: &str) {
                let filter = executor
                    .clone()
                    .tasks_subscription_acknowledgement(execution)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    task_subscription_ids(&filter).unwrap().unwrap(),
                    vec![TaskId::parse(task).unwrap()]
                );
                let events = executor
                    .clone()
                    .take_tasks_subscription_notifications(execution)
                    .unwrap();
                assert_eq!(events.len(), 1);
                assert_eq!(
                    serde_json::to_value(&events[0]).unwrap()["params"]["taskId"],
                    task
                );
                assert!(
                    executor
                        .take_tasks_subscription_notifications(execution)
                        .unwrap()
                        .is_empty()
                );
                assert_eq!(executor.pending_records().len(), 1);
            }

            fn same_wire_identity(left: &Execution, right: &Execution) {
                assert_eq!(left.request_id(), right.request_id());
                assert_eq!(left.generation(), right.generation());
                assert!(!SharedExecutorState::ptr_eq(&left.state, &right.state));
            }

            #[test]
            fn foreign_handle_cannot_observe_another_executors_acknowledgement() {
                let cx = Cx::for_testing();
                let (first, foreign) = subscribed(&cx, "task-first");
                let (second, local) = subscribed(&cx, "task-second");
                same_wire_identity(&foreign, &local);
                assert_eq!(
                    second
                        .tasks_subscription_acknowledgement(&foreign)
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidParams
                );
                assert_live_subscription(&second, &local, "task-second");
                assert_live_subscription(&first, &foreign, "task-first");
            }

            #[test]
            fn foreign_handle_cannot_drain_another_executors_notifications() {
                let cx = Cx::for_testing();
                let (first, foreign) = subscribed(&cx, "task-first");
                let (second, local) = subscribed(&cx, "task-second");
                same_wire_identity(&foreign, &local);
                assert_eq!(
                    second
                        .take_tasks_subscription_notifications(&foreign)
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidParams
                );
                assert_live_subscription(&second, &local, "task-second");
                assert_live_subscription(&first, &foreign, "task-first");
            }

            #[test]
            fn foreign_wait_refusal_cannot_remove_local_subscription_state() {
                let cx = Cx::for_testing();
                let (first, mut foreign) = subscribed(&cx, "task-first");
                let (second, local) = subscribed(&cx, "task-second");
                same_wire_identity(&foreign, &local);
                assert_eq!(
                    second
                        .wait_tasks_subscription(&cx, &mut foreign)
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidParams
                );
                // The original error path already returned InvalidParams,
                // but removed the local entry with this same (ID, generation).
                // Retained accepted filters AND events prove absence of that
                // destructive side effect; the error code alone cannot.
                assert_live_subscription(&second, &local, "task-second");
                assert_live_subscription(&first, &foreign, "task-first");
                assert!(second.terminal_error().is_none());
            }

            #[test]
            fn foreign_terminal_poll_leaves_both_subscription_owners_live() {
                let cx = Cx::for_testing();
                let (first, mut foreign) = subscribed(&cx, "task-first");
                let (second, local) = subscribed(&cx, "task-second");
                same_wire_identity(&foreign, &local);
                assert_eq!(
                    second
                        .try_take_tasks_subscription_terminal(&mut foreign)
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidParams
                );
                assert_live_subscription(&second, &local, "task-second");
                assert_live_subscription(&first, &foreign, "task-first");
            }
        }
    }

    fn request(id: i64) -> JsonRpcRequest {
        JsonRpcRequest::new(
            "tools/call",
            Some(serde_json::json!({
                "id": id,
                "_meta": {"progressToken": id},
            })),
            id,
        )
    }

    fn response(id: i64, result: serde_json::Value) -> JsonRpcMessage {
        JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), result))
    }

    fn source_frame(message: JsonRpcMessage) -> ReceivedTransportFrame {
        let source = serde_json::to_vec(&message).expect("scripted message serializes");
        ReceivedTransportFrame::admit(source.into_boxed_slice())
            .expect("scripted source frame passes transport admission")
    }

    fn legacy_reverse_request(id: i64) -> JsonRpcMessage {
        JsonRpcMessage::Request(JsonRpcRequest::new(
            "sampling/createMessage",
            Some(serde_json::json!({"messages": [], "maxTokens": 9})),
            id,
        ))
    }

    #[cfg(feature = "tasks")]
    fn tasks_subscription_request(id: i64, task_id: &TaskId) -> JsonRpcRequest {
        let mut notifications = SubscriptionFilter::default();
        fastmcp_protocol::set_task_subscription_ids(&mut notifications, vec![task_id.clone()])
            .expect("compose a bounded Tasks subscription filter");
        JsonRpcRequest::new(
            SUBSCRIPTIONS_LISTEN,
            Some(serde_json::json!({
                "_meta": fastmcp_protocol::FinalRequestMeta::new(fastmcp_protocol::ClientCapabilities::default()),
                "notifications": notifications,
            })),
            id,
        )
    }

    #[cfg(feature = "tasks")]
    fn task_tool_call_request(id: i64) -> JsonRpcRequest {
        JsonRpcRequest::new(
            TOOLS_CALL,
            Some(serde_json::json!({
                "name": "long-running-tool",
                "arguments": {},
                "_meta": fastmcp_protocol::FinalRequestMeta::new(fastmcp_protocol::ClientCapabilities::default()),
            })),
            id,
        )
    }

    #[cfg(feature = "tasks")]
    fn tasks_subscription_acknowledgement(id: i64, task_id: &TaskId) -> JsonRpcMessage {
        JsonRpcMessage::Request(task_filter_acknowledgement(
            &Value::from(id),
            &serde_json::json!({"taskIds": [task_id]}),
        ))
    }

    #[cfg(feature = "tasks")]
    fn task_filter_acknowledgement(id: &Value, notifications: &Value) -> JsonRpcRequest {
        JsonRpcRequest::notification(
            "notifications/subscriptions/acknowledged",
            Some(serde_json::json!({
                "_meta": {"io.modelcontextprotocol/subscriptionId": id},
                "notifications": notifications,
            })),
        )
    }

    #[cfg(feature = "tasks")]
    fn tasks_status_notification(id: i64, task_id: &TaskId) -> JsonRpcMessage {
        JsonRpcMessage::Request(JsonRpcRequest::notification(
            TASK_STATUS_NOTIFICATION,
            Some(serde_json::json!({
                "_meta": {"io.modelcontextprotocol/subscriptionId": id},
                "taskId": task_id,
                "status": "working",
                "createdAt": "2026-07-28T12:00:00.000Z",
                "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
                "ttlMs": null,
            })),
        ))
    }

    #[cfg(feature = "tasks")]
    fn completed_task_notification_source(id: i64, task_id: &TaskId, text_bytes: usize) -> String {
        let task_id = serde_json::to_string(task_id).unwrap();
        let text = "x".repeat(text_bytes);
        format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/tasks","params":{{"_meta":{{"io.modelcontextprotocol/subscriptionId":{id}}},"taskId":{task_id},"status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{{"content":[{{"type":"text","text":"{text}"}}],"x-exact":1.2300e+4,"x-large":123456789012345678901234567890}}}}}}"#
        )
    }

    #[cfg(feature = "tasks")]
    fn task_notification_frame(source: &str) -> ReceivedTransportFrame {
        ReceivedTransportFrame::admit(source.as_bytes().to_vec().into_boxed_slice())
            .expect("the Task notification is an admitted source-preserving frame")
    }

    #[test]
    fn unit_clt_01_a_positive() {
        assert_eq!(
            clt_01_a_manifest_digest().as_bytes(),
            &[
                0x52, 0x7c, 0x4b, 0xdb, 0x5b, 0xdd, 0xff, 0x10, 0x95, 0xb3, 0x27, 0xf7, 0x92, 0x5b,
                0xcf, 0x73, 0xba, 0x6e, 0xd0, 0x05, 0x22, 0x5b, 0x8b, 0x59, 0x91, 0x6b, 0x0b, 0x7e,
                0xe3, 0x88, 0x62, 0xb7,
            ],
        );
        let executor = RequestExecutor::new(ScriptedTransport::new([
            Ok(response(999, serde_json::json!({"unknown": true}))),
            Ok(response(
                2,
                serde_json::json!({"kind": "input-required", "x": [1, 2]}),
            )),
            Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                "notifications/message",
                Some(serde_json::json!({"level": "info"})),
            ))),
            Ok(response(
                1,
                serde_json::json!({"kind": "complete", "extra": {"n": 9007199254740993u64}}),
            )),
        ]));
        let cx = Cx::for_testing();
        let mut first = executor
            .execute(&cx, request(1))
            .expect("first request commits");
        let mut second = executor
            .execute(&cx, request(2))
            .expect("second request commits");

        let records = executor.pending_records();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|record| {
            record.correlation_key
                == record
                    .request_id
                    .correlation_key()
                    .expect("committed request IDs remain canonicalizable")
                && record.send_committed
                && record.request_state == ExecutionTerminalState::Pending
                && record.terminal_state == ExecutionTerminalState::Pending
                && !record.cancellation_committed
                && record.tombstone_generation.is_none()
                && record.idle_deadline <= record.absolute_deadline
        }));

        let first_response = executor
            .wait(&cx, &mut first)
            .expect("reordered first response");
        assert_eq!(first_response.id, Some(RequestId::Number(1)));
        assert_eq!(
            first_response.result,
            Some(serde_json::json!({"kind": "complete", "extra": {"n": 9007199254740993u64}}))
        );
        let second_response = executor
            .wait(&cx, &mut second)
            .expect("stored second response");
        assert_eq!(second_response.id, Some(RequestId::Number(2)));
        assert_eq!(
            second_response.result,
            Some(serde_json::json!({"kind": "input-required", "x": [1, 2]}))
        );
        let notifications = executor.take_notifications();
        assert_eq!(notifications.len(), 1);
        assert_eq!(executor.pending_records().len(), 0);
        let uncorrelated = executor.take_uncorrelated_responses();
        assert_eq!(uncorrelated.len(), 1);
        assert_eq!(uncorrelated[0].id, Some(RequestId::Number(999)));

        let malformed = RequestExecutor::new(ScriptedTransport::new([Err(TransportError::Codec(
            CodecError::Json(
                serde_json::from_str::<serde_json::Value>("{").expect_err("invalid JSON"),
            ),
        ))]));
        let mut malformed_first = malformed
            .execute(&cx, request(11))
            .expect("first malformed-owner request commits");
        let mut malformed_second = malformed
            .execute(&cx, request(12))
            .expect("second malformed-owner request commits");
        let error = malformed
            .drive(&cx)
            .expect_err("malformed peer ingress fails locally without a peer response");
        assert_eq!(error.code, fastmcp_core::McpErrorCode::InternalError);
        assert_eq!(
            malformed
                .wait(&cx, &mut malformed_first)
                .expect_err("first owner receives the fanout failure")
                .code,
            fastmcp_core::McpErrorCode::InternalError,
        );
        assert_eq!(
            malformed
                .wait(&cx, &mut malformed_second)
                .expect_err("second owner receives the same fanout failure")
                .code,
            fastmcp_core::McpErrorCode::InternalError,
        );
        assert_eq!(malformed.state.borrow().transport.sent.len(), 2);

        let closed = RequestExecutor::new(ScriptedTransport::new([Err(TransportError::Closed)]));
        let mut closed_first = closed
            .execute(&cx, request(13))
            .expect("first connection-loss owner request commits");
        let mut closed_second = closed
            .execute(&cx, request(14))
            .expect("second connection-loss owner request commits");
        assert!(closed.drive(&cx).is_err());
        assert_eq!(
            closed
                .wait(&cx, &mut closed_first)
                .expect_err("first owner receives connection loss")
                .code,
            fastmcp_core::McpErrorCode::InternalError,
        );
        assert_eq!(
            closed
                .wait(&cx, &mut closed_second)
                .expect_err("second owner receives connection loss")
                .code,
            fastmcp_core::McpErrorCode::InternalError,
        );

        let abandoned = RequestExecutor::new(ScriptedTransport::new([
            Ok(response(31, serde_json::json!({"late": true}))),
            Ok(response(32, serde_json::json!({"current": true}))),
        ]));
        let dropped = abandoned
            .execute(&cx, request(31))
            .expect("abandoned request commits");
        drop(dropped);
        let mut current = abandoned
            .execute(&cx, request(32))
            .expect("next request drains the cancelled owner first");
        let current_response = abandoned
            .wait(&cx, &mut current)
            .expect("late tombstone response cannot poison the next generation");
        assert_eq!(current_response.id, Some(RequestId::Number(32)));
        assert_eq!(abandoned.state.borrow().transport.sent.len(), 3);

        let backpressured = RequestExecutor::new(ScriptedTransport {
            received: VecDeque::new(),
            received_frames: VecDeque::new(),
            sent: Vec::new(),
            send_error: Some(std::io::ErrorKind::WouldBlock),
            io_calls: [0; 3],
        });
        assert!(backpressured.execute(&cx, request(21)).is_err());
        assert_eq!(backpressured.pending_records().len(), 0);
        assert!(backpressured.execute(&cx, request(22)).is_err());
    }

    #[test]
    fn modern_reverse_request_is_rejected_without_mutating_legacy_handler_state() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([Ok(legacy_reverse_request(700))]),
            ResultPeerEra::Modern,
        );
        let _execution = executor
            .execute(&cx, request(42))
            .expect("outer request commits before modern peer ingress");
        let pending_before = executor.pending_records();

        executor
            .drive(&cx)
            .expect("modern legacy-shaped reverse request is rejected locally");

        assert!(executor.take_reverse_requests().is_empty());
        assert_eq!(executor.pending_records(), pending_before);
        let state = executor.state.borrow();
        assert!(state.pending_reverse_requests.is_empty());
        assert_eq!(state.reverse_requests.len(), 0);
        assert_eq!(state.transport.sent.len(), 2);
        let JsonRpcMessage::Response(rejection) = &state.transport.sent[1] else {
            panic!("modern reverse request receives one JSON-RPC error response");
        };
        assert_eq!(rejection.id, Some(RequestId::Number(700)));
        let error = rejection
            .error
            .as_ref()
            .expect("rejection carries an error");
        assert_eq!(
            error.code.as_i32(),
            Some(i32::from(McpErrorCode::MethodNotFound))
        );
        assert_eq!(error.message, "Method not found");
    }

    fn publication_document(id: Option<i64>) -> JsonRpcRequest {
        let params = format!(
            r#"{{"z":1.20e+4,"nested":{{"text":"{}"}},"a":null}}"#,
            "payload".repeat(4096)
        );
        let mut document =
            JsonRpcRequest::notification_with_raw_params("example/document", params, 64 * 1024)
                .unwrap();
        document.id = id.map(RequestId::Number);
        document
    }

    fn publication_buffer(params: Option<&Value>) -> *const u8 {
        params.unwrap()["nested"]["text"].as_str().unwrap().as_ptr()
    }

    #[test]
    fn sync_commit_borrows_the_original_request_payload() {
        let cx = Cx::for_testing();
        let (transport, mut peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(1);
        let executor = RequestExecutor::new(transport);
        let document = publication_document(Some(41));
        let buffer = publication_buffer(document.params.as_ref());
        let expected = serde_json::to_vec(&document).unwrap();
        let owner = executor
            .execute_with_commit(
                &cx,
                document,
                ExecutionTimeoutPolicy::Request(RequestTimeoutPolicy::default()),
                None,
                None,
                |transport, cx, message| {
                    let JsonRpcMessage::Request(wire) = message else {
                        panic!("expected the outgoing request");
                    };
                    assert_eq!(publication_buffer(wire.params.as_ref()), buffer);
                    transport.send_with_commit_status(cx, message)
                },
            )
            .unwrap()
            .break_value()
            .unwrap();
        assert_eq!(owner.request_id(), &RequestId::Number(41));
        #[cfg(feature = "tasks")]
        assert_eq!(publication_buffer(owner.params.as_ref()), buffer);
        let frame = peer.recv_with_source(&cx).unwrap();
        assert_eq!(frame.source(), expected.as_slice());
        assert!(frame.raw_params().unwrap().starts_with(r#"{"z":1.20e+4,"#));
    }

    #[test]
    fn external_publication_returns_the_same_request_until_controls_commit() {
        for staged in [false, true] {
            let cx = Cx::for_testing();
            let cancellation = McpRequestCancellation::new();
            let executor = external_executor();
            let source = serde_json::to_vec(&legacy_reverse_request(700)).unwrap();
            executor
                .drive_frame(&cx, ReceivedTransportFrame::admit(source).unwrap())
                .unwrap();
            let mut document = publication_document(Some(42));
            let buffer = publication_buffer(document.params.as_ref());
            let expected = serde_json::to_vec(&document).unwrap();
            let calls = Cell::new(0);
            let publish = |message: &JsonRpcMessage| {
                calls.set(calls.get() + 1);
                let JsonRpcMessage::Request(wire) = message else {
                    panic!("expected a request after servicing the peer");
                };
                assert_eq!(publication_buffer(wire.params.as_ref()), buffer);
                assert_eq!(serde_json::to_vec(message).unwrap(), expected);
                Ok(())
            };
            let attempt = |request| {
                let policy = RequestTimeoutPolicy::default();
                if staged {
                    executor.prepare_external(
                        &cx,
                        &cancellation,
                        request,
                        ExternalExecutionPolicy::Request(policy),
                        publish,
                    )
                } else {
                    executor.execute_external(&cx, &cancellation, request, policy, publish)
                }
            };
            for _ in 0..2 {
                document = attempt(document).unwrap().continue_value().unwrap();
                assert_eq!(publication_buffer(document.params.as_ref()), buffer);
                assert_eq!(calls.get(), 0);
                assert_eq!(executor.state.borrow().next_generation, 0);
                assert!(executor.pending_records().is_empty());
            }
            assert!(executor.commit_external_control(|_| Ok(())).unwrap());
            let mut owner = attempt(document).unwrap().break_value().unwrap();
            assert_eq!(calls.get(), 1);
            assert_eq!(owner.generation(), 1);
            assert_eq!(owner.request_id(), &RequestId::Number(42));
            #[cfg(feature = "tasks")]
            assert_eq!(publication_buffer(owner.params.as_ref()), buffer);
            assert_eq!(executor.pending_records()[0].send_committed, !staged);
            if staged {
                executor.confirm_external_commit(&mut owner).unwrap();
                assert!(executor.pending_records()[0].send_committed);
            }
        }
    }

    #[test]
    fn deferred_notifications_reuse_exact_params_and_publish_once() {
        let cx = Cx::for_testing();
        let cancellation = McpRequestCancellation::new();
        let executor = external_executor();
        let source = serde_json::to_vec(&legacy_reverse_request(700)).unwrap();
        executor
            .drive_frame(&cx, ReceivedTransportFrame::admit(source).unwrap())
            .unwrap();
        let document = publication_document(None);
        let buffer = publication_buffer(document.params.as_ref());
        let expected = serde_json::to_vec(&document).unwrap();
        let unsent = executor
            .send_external_notification(&cx, &cancellation, document, |_| {
                panic!("no notification may pass the queued reply");
            })
            .unwrap()
            .continue_value()
            .unwrap();
        assert_eq!(publication_buffer(unsent.params.as_ref()), buffer);
        assert!(executor.commit_external_control(|_| Ok(())).unwrap());
        let calls = Cell::new(0);
        let result = executor
            .send_external_notification(&cx, &cancellation, unsent, |message| {
                calls.set(calls.get() + 1);
                let JsonRpcMessage::Request(wire) = message else {
                    panic!("expected a notification");
                };
                assert!(wire.is_notification());
                assert_eq!(publication_buffer(wire.params.as_ref()), buffer);
                assert_eq!(serde_json::to_vec(message).unwrap(), expected);
                Ok(())
            })
            .unwrap();
        assert!(result.is_break());
        assert_eq!(calls.get(), 1);
        assert_eq!(executor.state.borrow().next_generation, 0);
        assert!(executor.pending_records().is_empty());
    }

    #[test]
    fn prepared_external_drop_under_state_contention_releases_without_cancellation() {
        let cx = Cx::for_testing();
        let cancellation = McpRequestCancellation::new();
        let executor = external_executor();
        let prepared = executor
            .prepare_external(
                &cx,
                &cancellation,
                request(1),
                ExternalExecutionPolicy::Request(RequestTimeoutPolicy::default()),
                |_| Ok(()),
            )
            .unwrap()
            .break_value()
            .unwrap();
        let state = executor.state.borrow_mut();
        drop(prepared);
        drop(state);
        assert!(!executor.has_external_controls(&cx).unwrap());
        assert!(executor.pending_records().is_empty());
        assert!(executor.terminal_records().is_empty());
        assert!(executor.take_cancellation_events().is_empty());
        assert!(executor.state.borrow().tombstones.is_empty());
        let mut reuse = executor
            .prepare_external(
                &cx,
                &cancellation,
                request(1),
                ExternalExecutionPolicy::Request(RequestTimeoutPolicy::default()),
                |_| Ok(()),
            )
            .unwrap()
            .break_value()
            .unwrap();
        executor.confirm_external_commit(&mut reuse).unwrap();
        assert!(executor.pending_records()[0].send_committed);
    }

    #[test]
    fn abandoned_external_line_needs_flush_before_cancellation() {
        let cx = Cx::for_testing();
        for contended in [false, true] {
            for (written, flushed) in [(false, false), (true, false), (true, true)] {
                let executor = external_executor();
                let mut line = None;
                let mut owner = executor
                    .prepare_external(
                        &cx,
                        &McpRequestCancellation::new(),
                        request(17),
                        ExternalExecutionPolicy::Request(RequestTimeoutPolicy::default()),
                        |message| {
                            line = Some(message.clone());
                            Ok(())
                        },
                    )
                    .unwrap()
                    .break_value()
                    .unwrap();
                if written {
                    executor.external_frame_written(&line.unwrap(), false);
                }
                if flushed {
                    executor.confirm_external_commit(&mut owner).unwrap();
                }
                let guard = contended.then(|| executor.state.borrow_mut());
                drop(owner);
                drop(guard);
                assert_eq!(executor.has_external_controls(&cx).unwrap(), flushed);
                assert!(executor.pending_records().is_empty());
                assert!(executor.terminal_records().is_empty());
                assert_eq!(executor.state.borrow().tombstones.len(), usize::from(flushed));
                let events = executor.take_cancellation_events();
                if flushed {
                    assert_eq!(
                        events,
                        vec![CancellationRequested {
                            request_id: RequestId::Number(17),
                            reason: ExecutionTerminalReason::CallerDropped,
                        }]
                    );
                    let control = executor.next_external_control().unwrap().unwrap();
                    let JsonRpcMessage::Request(message) = control.message() else {
                        panic!("a committed request must emit cancellation on drop");
                    };
                    assert!(message.is_notification());
                    assert_eq!(message.method, "notifications/cancelled");
                    assert_eq!(message.params.as_ref().unwrap()["requestId"], 17);
                    executor.confirm_external_control(control).unwrap();
                } else {
                    assert!(events.is_empty());
                }
                assert!(executor.next_external_control().unwrap().is_none());
            }
        }
    }

    #[test]
    fn external_reverse_rejection_retains_unsent_control_and_precedes_application_admission() {
        let cx = Cx::for_testing();
        let cancellation = McpRequestCancellation::new();
        let executor = external_executor();
        let mut committed = Vec::new();
        let first = executor
            .execute_external(
                &cx,
                &cancellation,
                request(42),
                RequestTimeoutPolicy::default(),
                |message| {
                    committed.push(message.clone());
                    Ok(())
                },
            )
            .unwrap()
            .break_value()
            .unwrap();
        let before = executor.pending_records();
        let source = serde_json::to_vec(&legacy_reverse_request(42)).unwrap();
        executor
            .drive_frame(&cx, ReceivedTransportFrame::admit(source).unwrap())
            .unwrap();
        assert!(executor.has_external_controls(&cx).unwrap());
        assert_eq!(executor.pending_records(), before);
        assert!(
            executor
                .commit_external_control(|_| {
                    Err(TransportError::Io(std::io::Error::from(
                        std::io::ErrorKind::WouldBlock,
                    )))
                })
                .is_err()
        );
        assert!(executor.has_external_controls(&cx).unwrap());
        assert!(executor.terminal_error().is_none());
        assert_eq!(executor.pending_records(), before);
        assert!(
            executor
                .execute_external(
                    &cx,
                    &cancellation,
                    request(43),
                    RequestTimeoutPolicy::default(),
                    |_| panic!("new application work cannot pass an uncommitted control"),
                )
                .unwrap()
                .is_continue()
        );
        assert_eq!(executor.state.borrow().next_generation, first.generation());

        assert!(
            executor
                .commit_external_control(|message| {
                    committed.push(message.clone());
                    Ok(())
                })
                .unwrap()
        );
        assert!(!executor.has_external_controls(&cx).unwrap());
        let JsonRpcMessage::Response(rejection) = &committed[1] else {
            panic!("external driver commits the exact queued rejection");
        };
        assert_eq!(rejection.id, Some(RequestId::Number(42)));
        assert_eq!(
            rejection.error.as_ref().unwrap().code.as_i32(),
            Some(-32601)
        );
        assert_eq!(
            rejection.error.as_ref().unwrap().message,
            "Method not found"
        );
        assert!(rejection.error.as_ref().unwrap().data.is_none());
        let second = executor
            .execute_external(
                &cx,
                &cancellation,
                request(43),
                RequestTimeoutPolicy::default(),
                |message| {
                    committed.push(message.clone());
                    Ok(())
                },
            )
            .unwrap()
            .break_value()
            .unwrap();
        assert_eq!(second.generation(), first.generation() + 1);
        assert_eq!(committed.len(), 3);
        assert!(executor.state.borrow().transport.sent.is_empty());
        assert!(executor.take_cancellation_events().is_empty());
        assert!(executor.terminal_records().is_empty());
    }

    #[test]
    fn legacy_reverse_request_remains_available_to_the_handler_boundary() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([Ok(legacy_reverse_request(700))]),
            ResultPeerEra::Legacy,
        );
        let _execution = executor
            .execute(&cx, request(42))
            .expect("outer request commits before legacy peer ingress");
        let pending_before = executor.pending_records();

        executor
            .drive(&cx)
            .expect("legacy reverse request reaches the handler boundary");

        let reverse_requests = executor.take_reverse_requests();
        assert_eq!(reverse_requests.len(), 1);
        assert_eq!(reverse_requests[0].request_id(), &RequestId::Number(700));
        assert_eq!(
            reverse_requests[0].request().method,
            "sampling/createMessage"
        );
        assert_eq!(executor.pending_records(), pending_before);
        executor
            .respond_to_reverse_request(&cx, &reverse_requests[0], serde_json::json!({"ok": true}))
            .expect("legacy handler result is sent for its exact request ID");

        let state = executor.state.borrow();
        assert!(state.pending_reverse_requests.is_empty());
        assert!(state.reverse_requests.is_empty());
        assert_eq!(state.transport.sent.len(), 2);
        let JsonRpcMessage::Response(response) = &state.transport.sent[1] else {
            panic!("legacy handler result is a JSON-RPC response");
        };
        assert_eq!(response.id, Some(RequestId::Number(700)));
        assert_eq!(response.result, Some(serde_json::json!({"ok": true})));
    }

    #[test]
    fn reverse_reply_cannot_bypass_cancellation_with_a_permissive_transport() {
        let live = Cx::for_testing();
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        // ScriptedTransport accepts every send without consulting its Cx.
        let executor =
            RequestExecutor::new(ScriptedTransport::new([Ok(legacy_reverse_request(9))]));
        executor.drive(&live).unwrap();
        let reverse = executor.take_reverse_requests().pop().unwrap();
        let respond = |cx: &Cx| executor.respond_to_reverse_request(cx, &reverse, Value::Null);
        assert_eq!(
            respond(&cancelled).unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        assert!(reverse.cancellation().is_open());
        assert!(executor.state.borrow().transport.sent.is_empty());
        respond(&live).unwrap();
        assert!(respond(&live).is_err());
        let state = executor.state.borrow();
        let [JsonRpcMessage::Response(reply)] = state.transport.sent.as_slice() else {
            panic!("the live retry must be the only response");
        };
        assert_eq!(reply.id, Some(RequestId::Number(9)));
    }

    #[test]
    fn reverse_request_capacity_includes_dequeued_live_owners() {
        for release_one in [true, false] {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::new(ScriptedTransport::new(
                (0..=MAX_RETAINED_PEER_ACTIVITY)
                    .map(|index| Ok(legacy_reverse_request(i64::try_from(index).unwrap()))),
            ));
            let mut owners = Vec::new();
            for _ in 0..MAX_RETAINED_PEER_ACTIVITY {
                executor.drive(&cx).expect("the admitted live owner fits");
                owners.extend(executor.take_reverse_requests());
            }
            {
                let state = executor.state.borrow();
                assert!(state.reverse_requests.is_empty());
                assert_eq!(
                    state.pending_reverse_requests.len(),
                    MAX_RETAINED_PEER_ACTIVITY
                );
            }
            if release_one {
                executor
                    .respond_to_reverse_request(&cx, &owners[0], serde_json::json!({"ok": true}))
                    .expect("responding releases one active slot");
                executor
                    .drive(&cx)
                    .expect("exactly one replacement owner fits");
                let replacement = executor.take_reverse_requests();
                assert_eq!(replacement.len(), 1);
                assert_eq!(
                    executor.state.borrow().pending_reverse_requests.len(),
                    MAX_RETAINED_PEER_ACTIVITY
                );
                assert!(!owners[1].cancellation().is_cancel_requested());
            } else {
                let error = executor
                    .drive(&cx)
                    .expect_err("dequeue alone must not permit another active reverse request");
                assert_eq!(error.message, "Client reverse-request capacity is full");
                let state = executor.state.borrow();
                assert!(state.pending_reverse_requests.is_empty());
                assert!(state.reverse_requests.is_empty());
                assert!(state.transport.sent.is_empty());
                assert!(
                    owners
                        .iter()
                        .all(|owner| owner.cancellation().is_cancel_requested())
                );
            }
        }
    }

    #[test]
    fn reverse_request_drop_reclaims_capacity_and_cancels_only_the_last_clone() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new(
            (0..=MAX_RETAINED_PEER_ACTIVITY).map(|_| Ok(legacy_reverse_request(700))),
        ));
        for _ in 0..=MAX_RETAINED_PEER_ACTIVITY {
            executor
                .drive(&cx)
                .expect("abandoned prior ownership is reclaimed");
            let mut owners = executor.take_reverse_requests();
            let owner = owners.pop().expect("one reverse owner was admitted");
            let clone = owner.clone();
            let cancellation = owner.cancellation().clone();
            drop(owner);
            assert!(!cancellation.is_cancel_requested());
            executor
                .poll_timeouts_at(&cx, Instant::now())
                .expect("live clone remains owned during maintenance");
            assert_eq!(executor.state.borrow().pending_reverse_requests.len(), 1);
            drop(clone);
            assert!(cancellation.is_cancel_requested());
            executor
                .poll_timeouts_at(&cx, Instant::now())
                .expect("maintenance releases abandoned ownership");
            assert!(executor.state.borrow().pending_reverse_requests.is_empty());
        }
        assert!(executor.state.borrow().transport.sent.is_empty());
    }

    #[test]
    fn reverse_request_live_clone_prevents_same_id_replacement() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([
            Ok(legacy_reverse_request(700)),
            Ok(legacy_reverse_request(700)),
        ]));
        executor.drive(&cx).unwrap();
        let mut owners = executor.take_reverse_requests();
        let owner = owners.pop().unwrap();
        let clone = owner.clone();
        drop(owner);
        let error = executor
            .drive(&cx)
            .expect_err("one surviving clone still owns the first request incarnation");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert!(clone.cancellation().is_cancel_requested());
        assert!(executor.state.borrow().transport.sent.is_empty());
        assert!(
            executor
                .respond_to_reverse_request(&cx, &clone, serde_json::json!({"late": true}))
                .is_err()
        );
        assert!(executor.state.borrow().transport.sent.is_empty());
    }

    #[test]
    fn unit_clt_01_a_planted_negative() {
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let cx = Cx::for_testing();
        let _first = executor
            .execute(&cx, request(7))
            .expect("baseline request commits");
        let before = executor.pending_records();
        let error = executor
            .execute(&cx, request(7))
            .expect_err("changing only the correlation ID to a duplicate must fail");
        assert_eq!(error.code, fastmcp_core::McpErrorCode::InvalidRequest);
        assert_eq!(executor.pending_records(), before);
        assert_eq!(executor.state.borrow().transport.sent.len(), 1);
        assert!(executor.take_notifications().is_empty());
        assert_eq!(executor.take_uncorrelated_responses().len(), 0);
    }

    // Size fixtures from the actual JSON envelope, independently of the
    // executor's counting writer. ASCII padding needs no JSON escapes.
    fn sized_peer_message(
        bytes: usize,
        build: impl Fn(String) -> JsonRpcMessage,
    ) -> JsonRpcMessage {
        let overhead = serde_json::to_vec(&build(String::new())).unwrap().len();
        build("x".repeat(bytes - overhead))
    }

    fn sized_diagnostic(notification: bool, bytes: usize) -> JsonRpcMessage {
        sized_peer_message(bytes, |padding| {
            if notification {
                JsonRpcRequest::notification(
                    "notifications/message",
                    Some(serde_json::json!({"level": "info", "data": padding})),
                )
                .into()
            } else {
                response(91, Value::String(padding))
            }
        })
    }

    fn drive_typed(
        executor: &RequestExecutor<ScriptedTransport>,
        cx: &Cx,
        message: JsonRpcMessage,
    ) -> McpResult<()> {
        executor
            .state
            .borrow_mut()
            .transport
            .received
            .push_back(Ok(message));
        executor.drive(cx)
    }

    #[test]
    fn observer_drain_preserves_unselected_charge_order_and_deadlines() {
        let cx = Cx::for_testing();
        let executor = external_executor();
        let publish = |id| {
            executor
                .execute_external(
                    &cx,
                    &McpRequestCancellation::new(),
                    request(id),
                    RequestTimeoutPolicy::default(),
                    |_| Ok(()),
                )
                .unwrap()
                .break_value()
                .unwrap()
        };
        let log = |bytes| {
            executor
                .drive_frame(&cx, source_frame(sized_diagnostic(true, bytes)))
                .unwrap();
        };
        let sizes = |events: Vec<JsonRpcRequest>| {
            events
                .iter()
                .map(|event| serde_json::to_vec(event).unwrap().len())
                .collect::<Vec<_>>()
        };
        log(200);
        let mut first = publish(42);
        let pending = executor.pending_records();
        log(201);
        log(202);
        assert_eq!(executor.pending_records(), pending);
        let mut second = publish(43);
        log(203);
        assert!(second.pop_observed_notification(None).is_none());
        assert_eq!(executor.state.borrow().notifications.bytes, 806);
        assert!(first.has_observed_notification(None));
        assert!(first.pop_observed_notification(Some("other")).is_none());
        assert_eq!(executor.state.borrow().notifications.bytes, 806);
        let one = first.pop_observed_notification(None).unwrap();
        assert_eq!(executor.state.borrow().notifications.bytes, 605);
        let two = first.pop_observed_notification(None).unwrap();
        assert_eq!(sizes(vec![one, two]), [201, 202]);
        assert_eq!(executor.state.borrow().notifications.bytes, 403);
        assert!(!first.has_observed_notification(None));
        assert!(first.pop_observed_notification(None).is_none());
        assert_eq!(sizes(executor.take_notifications()), [200, 203]);
        assert_eq!(executor.state.borrow().notifications.bytes, 0);
        assert_eq!(executor.pending_records().len(), 2);
    }

    #[test]
    fn peer_diagnostic_queue_byte_limits_are_independent_and_reusable() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([]));
        let mut owner = executor.execute(&cx, request(42)).unwrap();
        let pending = executor.pending_records();
        let half = MAX_PEER_QUEUE_BYTES / 2;
        for notification in [false, true] {
            for _ in 0..2 {
                drive_typed(&executor, &cx, sized_diagnostic(notification, half)).unwrap();
            }
        }
        assert_eq!(executor.pending_records(), pending);
        assert_eq!(executor.take_uncorrelated_responses().len(), 2);
        drive_typed(&executor, &cx, sized_diagnostic(false, half)).unwrap();
        assert_eq!(executor.take_notifications().len(), 2);
        drive_typed(&executor, &cx, sized_diagnostic(true, half)).unwrap();
        assert_eq!(executor.take_uncorrelated_responses().len(), 1);
        assert_eq!(executor.take_notifications().len(), 1);
        let reply = response(42, serde_json::json!({"content":[]}));
        drive_typed(&executor, &cx, reply).unwrap();
        assert_eq!(
            executor.wait(&cx, &mut owner).unwrap().id,
            Some(RequestId::Number(42))
        );
    }

    #[test]
    fn peer_diagnostic_overflow_rejects_one_extra_byte_without_evicting() {
        let cx = Cx::for_testing();
        let half = MAX_PEER_QUEUE_BYTES / 2;
        for notification in [false, true] {
            let executor = RequestExecutor::new(ScriptedTransport::new([]));
            let mut owner = executor.execute(&cx, request(42)).unwrap();
            drive_typed(&executor, &cx, sized_diagnostic(notification, half)).unwrap();
            let overflow = drive_typed(&executor, &cx, sized_diagnostic(notification, half + 1));
            let expected = if notification {
                let retained = executor.take_notifications();
                assert_eq!(retained.len(), 1);
                assert_eq!(serde_json::to_vec(&retained[0]).unwrap().len(), half);
                let message = "Client peer-activity queue is full";
                assert_eq!(overflow.unwrap_err().message, message);
                message
            } else {
                // Response routing delivers the elected failure to the owner.
                overflow.unwrap();
                let retained = executor.take_uncorrelated_responses();
                assert_eq!(retained.len(), 1);
                assert_eq!(serde_json::to_vec(&retained[0]).unwrap().len(), half);
                "Client uncorrelated-response queue is full"
            };
            assert_eq!(
                executor.wait(&cx, &mut owner).unwrap_err().message,
                expected
            );
            assert!(executor.pending_records().is_empty());
            assert!(executor.terminal_error().is_some());
        }
    }

    #[test]
    fn executor_terminal_observation_does_not_wait_for_the_writer() {
        let cx = fastmcp_core::block_on(async { Cx::current().unwrap() });
        let (transport, _peer) = fastmcp_transport::memory::create_memory_transport_pair();
        let executor = RequestExecutor::new(transport);
        for failed in [false, true] {
            if failed {
                executor.fail_connection(McpError::internal_error("private first failure"));
                executor.stop_connection(McpError::internal_error("later stop"));
            }
            let observer = executor.clone();
            // Simulate the exclusion held by an in-flight native write. Drop
            // the guard before asserting so a regression cannot wedge teardown.
            let writer = executor.state.borrow_mut();
            let mut task = cx
                .spawn(move |_| async move { observer.terminal_error() })
                .unwrap();
            let limit = Instant::now() + Duration::from_secs(2);
            while !task.is_finished() && Instant::now() < limit {
                std::thread::sleep(Duration::from_millis(1));
            }
            let observed = task.try_join();
            drop(writer);
            let error = observed.unwrap().expect("observation waited for the writer");
            assert_eq!(
                error.as_ref().map(|error| error.message.as_str()),
                failed.then_some("private first failure")
            );
            assert!(!format!("{executor:?}").contains("private first failure"));
        }
    }

    #[test]
    fn observed_frame_reports_only_the_connection_failure_elected_by_this_turn() {
        let cx = Cx::for_testing();
        for id in [Some(RequestId::Number(42)), None] {
            let executor = RequestExecutor::new(ScriptedTransport::new([]));
            let mut owner = executor.execute(&cx, request(42)).unwrap();
            let mut sibling = executor.execute(&cx, request(43)).unwrap();
            let reply = JsonRpcResponse::error(
                id.clone(),
                McpError::invalid_request("request refused").into(),
            );
            let frame = source_frame(JsonRpcMessage::Response(reply));
            let failure = executor
                .drive_frame_observed(&cx, frame, Some(Instant::now()))
                .unwrap();
            if id.is_some() {
                assert!(failure.is_none());
                let response = executor.try_take_response(&mut owner).unwrap().unwrap();
                assert_eq!(response.id, id);
                assert_eq!(response.error.unwrap().message, "request refused");
                assert!(executor.try_take_response(&mut sibling).unwrap().is_none());
                assert!(executor.terminal_error().is_none());
            } else {
                let failure = failure.unwrap();
                assert_eq!(failure.message, "Peer response omitted a request ID");
                for pending in [&mut owner, &mut sibling] {
                    let error = executor.try_take_response(pending).unwrap_err();
                    assert_eq!(error.message, failure.message);
                    assert_eq!(error.code, failure.code);
                }
            }
        }
    }

    #[test]
    fn progress_renews_idle_from_receipt_without_crossing_absolute_deadline() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let idle = Duration::from_secs(10);
        let policy = RequestTimeoutPolicy::new(idle, Duration::from_secs(15)).unwrap();
        let mut owner = executor
            .execute_with_timeout_policy(&cx, request(42), policy)
            .unwrap();
        let initial = executor.pending_records().remove(0);
        let committed = initial.idle_deadline - idle;
        // A foreign token and repeated progress cannot extend the clock.
        // The last increase would renew past the absolute deadline.
        for (elapsed, token, progress, expected) in [
            (1, 41, 1, 10),
            (2, 42, 1, 12),
            (4, 42, 1, 12),
            (9, 42, 2, 15),
        ] {
            let event = serde_json::json!({
                "jsonrpc": "2.0", "method": "notifications/progress",
                "params": {"progressToken": token, "progress": progress}
            });
            let frame = ReceivedTransportFrame::admit(serde_json::to_vec(&event).unwrap()).unwrap();
            let failure = executor
                .drive_frame_observed(&cx, frame, Some(committed + Duration::from_secs(elapsed)))
                .unwrap();
            assert!(failure.is_none());
            let current = executor.pending_records().remove(0);
            assert_eq!(
                current.idle_deadline,
                committed + Duration::from_secs(expected)
            );
            assert_eq!(current.absolute_deadline, initial.absolute_deadline);
        }
        assert_eq!(owner.take_stream_notifications().unwrap().len(), 2);
        executor
            .poll_timeouts_at(&cx, initial.absolute_deadline)
            .unwrap();
        let error = executor.try_take_response(&mut owner).unwrap_err();
        assert_eq!(
            error.data,
            Some(serde_json::json!({"timeoutSource": "absolute"}))
        );
    }

    #[test]
    fn executor_progress_preserves_exact_values_and_orders_mathematically() {
        fn progress_frame(progress: &str) -> ReceivedTransportFrame {
            let source = format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":4.2e1,"progress":{progress},"total":-7.30E-12,"message":"bounded progress"}}}}"#,
            );
            ReceivedTransportFrame::admit(source.into_bytes().into_boxed_slice())
                .expect("the source frame admits exact bounded progress numbers")
        }

        let increasing = [
            "-1e400",
            "-1",
            "-1e-400",
            "-0.00e+4",
            "1e-400",
            "1.0000000000000000000001e-400",
            "9007199254740992",
            "9007199254740993",
            "1e400",
        ];
        for external_ingress in [false, true] {
            let frames = increasing.iter().map(|value| Ok(progress_frame(value)));
            let executor = RequestExecutor::with_source_frame_receiver(
                ScriptedTransport::with_source_frames(frames),
                ResultPeerEra::Modern,
                (!external_ingress).then_some(receive_scripted_source_frame),
            );
            let cx = Cx::for_testing();
            let mut execution = executor.execute(&cx, request(42)).expect("request commits");
            let absolute = executor.pending_records()[0].absolute_deadline;
            for value in increasing {
                if external_ingress {
                    executor
                        .drive_frame(&cx, progress_frame(value))
                        .expect("external ingress routes exact progress");
                } else {
                    executor
                        .drive(&cx)
                        .expect("self-owned ingress routes exact progress");
                }
                let stream = execution
                    .take_stream_notifications()
                    .expect("stream is live");
                assert_eq!(
                    stream.len(),
                    1,
                    "strictly increasing {value} must be delivered"
                );
                let params = stream[0].params.as_ref().expect("progress has parameters");
                let expected_progress: serde_json::Number = value
                    .parse()
                    .expect("bounded progress lexeme parses as serde_json::Number");
                assert_eq!(
                    params["progress"].as_number().unwrap().as_str(),
                    expected_progress.as_str()
                );
                assert_eq!(params["total"].as_number().unwrap().as_str(), "-7.30e-12");
                assert_eq!(
                    params["progressToken"].as_number().unwrap().as_str(),
                    "4.2e+1"
                );
                assert_eq!(executor.pending_records()[0].absolute_deadline, absolute);
            }
            let before = executor.pending_records();
            let repeated = progress_frame("10e399");
            if external_ingress {
                executor
                    .drive_frame(&cx, repeated)
                    .expect("equal value is ignored");
            } else {
                executor
                    .state
                    .borrow_mut()
                    .transport
                    .received_frames
                    .push_back(Ok(repeated));
                executor.drive(&cx).expect("equal value is ignored");
            }
            assert!(execution.take_stream_notifications().unwrap().is_empty());
            assert_eq!(
                executor.pending_records(),
                before,
                "equal values cannot reset idle"
            );
            assert_eq!(executor.take_notifications().len(), 1);
        }
    }

    #[test]
    fn executor_progress_token_owns_by_canonical_identity_not_spelling() {
        fn progress_frame(token: &str) -> ReceivedTransportFrame {
            let source = format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":{token},"progress":1,"total":2,"message":"bounded progress"}}}}"#,
            );
            ReceivedTransportFrame::admit(source.into_bytes().into_boxed_slice())
                .expect("the source frame admits an exact progress token")
        }

        let executor = RequestExecutor::with_source_frame_receiver(
            ScriptedTransport::with_source_frames(std::iter::empty()),
            ResultPeerEra::Modern,
            None,
        );
        let cx = Cx::for_testing();
        let mut execution = executor.execute(&cx, request(42)).expect("request commits");
        let before = executor.pending_records();
        // One digit away from 4.2e1, this spelling names 43: not the owner.
        executor
            .drive_frame(&cx, progress_frame("4.3e1"))
            .expect("an unowned progress token is an ordinary notification");
        assert!(execution.take_stream_notifications().unwrap().is_empty());
        assert_eq!(executor.pending_records(), before);
        assert_eq!(executor.take_notifications().len(), 1);
        // Another spelling of 42 is the owner, and keeps its own lexeme.
        executor
            .drive_frame(&cx, progress_frame("420e-1"))
            .expect("the canonical owner receives progress");
        let stream = execution.take_stream_notifications().unwrap();
        assert_eq!(stream.len(), 1);
        let params = stream[0].params.as_ref().expect("progress has parameters");
        assert_eq!(
            params["progressToken"].as_number().unwrap().as_str(),
            "420e-1"
        );
    }

    #[test]
    fn executor_progress_invalid_optional_fields_leave_state_unchanged() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_protocol_era(
            ScriptedTransport::new(std::iter::empty()),
            ProtocolEra::Modern2026,
        );
        let mut execution = executor.execute(&cx, request(42)).expect("request commits");
        let valid = serde_json::json!({
            "progressToken": 42, "progress": 1, "total": 0,
            "message": "progress may exceed total", "_meta": {}
        });
        for (member, invalid) in [
            ("total", serde_json::json!("2")),
            ("total", Value::Null),
            ("message", serde_json::json!(2)),
            ("message", Value::Null),
            ("_meta", serde_json::json!([])),
            ("_meta", Value::Null),
            (
                "total",
                Value::Number(
                    "1e10000"
                        .parse::<serde_json::Number>()
                        .expect("valid JSON number"),
                ),
            ),
            (
                "progress",
                Value::Number(
                    "1e10000"
                        .parse::<serde_json::Number>()
                        .expect("valid JSON number"),
                ),
            ),
        ] {
            let before = executor.pending_records();
            let mut invalid_params = valid.clone();
            invalid_params[member] = invalid;
            executor
                .state
                .borrow_mut()
                .transport
                .received
                .push_back(Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/progress",
                    Some(invalid_params),
                ))));
            executor
                .drive(&cx)
                .expect("invalid progress is uncorrelated activity");
            assert_eq!(
                executor.pending_records(),
                before,
                "invalid {member} cannot reset timers"
            );
            assert!(execution.take_stream_notifications().unwrap().is_empty());
            assert!(
                executor
                    .state
                    .borrow()
                    .pending
                    .values()
                    .next()
                    .unwrap()
                    .last_progress
                    .is_none()
            );
            assert_eq!(executor.take_notifications().len(), 1);
        }
        executor
            .state
            .borrow_mut()
            .transport
            .received
            .push_back(Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                "notifications/progress",
                Some(valid),
            ))));
        executor
            .drive(&cx)
            .expect("unchanged valid sibling is accepted");
        assert_eq!(execution.take_stream_notifications().unwrap().len(), 1);
    }

    #[test]
    fn executor_progress_byte_overflow_preserves_progress_and_deadline() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([]));
        let mut owner = executor.execute(&cx, request(42)).unwrap();
        let half = MAX_PEER_QUEUE_BYTES / 2;
        drive_typed(&executor, &cx, sized_progress(42, 1, half)).unwrap();
        let before = executor.pending_records();
        let oversized = || sized_progress(42, 2, half + 1);
        let error = drive_typed(&executor, &cx, oversized()).unwrap_err();
        assert_eq!(error.message, "Client request stream queue is full");
        assert_eq!(executor.pending_records(), before);
        let events = owner.take_stream_notifications().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].params.as_ref().unwrap()["progress"], 1);
        // An advanced marker would make this retry an unowned duplicate.
        drive_typed(&executor, &cx, oversized()).unwrap();
        let retried = owner.take_stream_notifications().unwrap();
        assert_eq!(retried.len(), 1);
        assert_eq!(retried[0].params.as_ref().unwrap()["progress"], 2);
        assert!(executor.take_notifications().is_empty());
    }

    fn sized_progress(token: i64, progress: u64, bytes: usize) -> JsonRpcMessage {
        sized_peer_message(bytes, |padding| {
            JsonRpcRequest::notification(
                "notifications/progress",
                Some(serde_json::json!({
                    "progressToken":token, "progress":progress, "message":padding
                })),
            )
            .into()
        })
    }

    #[test]
    fn request_stream_bytes_are_shared_and_released_with_the_owner() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([]));
        let mut first = executor.execute(&cx, request(41)).unwrap();
        let second = executor.execute(&cx, request(42)).unwrap();
        let mut third = executor.execute(&cx, request(43)).unwrap();
        let retained = || executor.state.borrow().stream_notifications.bytes;
        for token in [41, 42] {
            for progress in [1, 2] {
                let event = sized_progress(token, progress, MAX_PEER_QUEUE_BYTES / 2);
                drive_typed(&executor, &cx, event).unwrap();
            }
        }
        assert_eq!(retained(), MAX_REQUEST_STREAM_BYTES);
        let before = executor.pending_records();
        let next = || sized_progress(43, 1, 256);
        let error = drive_typed(&executor, &cx, next()).unwrap_err();
        assert_eq!(error.message, "Client request stream queue is full");
        assert_eq!(executor.pending_records(), before);
        assert_eq!(retained(), MAX_REQUEST_STREAM_BYTES);
        assert!(third.take_stream_notifications().unwrap().is_empty());

        let event = first.pop_stream_notification().unwrap();
        assert_eq!(event.params.as_ref().unwrap()["progress"], 1);
        assert_eq!(
            retained(),
            MAX_REQUEST_STREAM_BYTES - MAX_PEER_QUEUE_BYTES / 2
        );
        drop(event);
        executor.cancel(&cx, &mut first).unwrap();
        assert_eq!(retained(), MAX_PEER_QUEUE_BYTES);
        drive_typed(&executor, &cx, next()).unwrap();
        assert_eq!(retained(), MAX_PEER_QUEUE_BYTES + 256);
        drop(second);
        assert_eq!(retained(), 256);
        let reply = response(43, serde_json::json!({"content":[]}));
        drive_typed(&executor, &cx, reply).unwrap();
        assert_eq!(retained(), 256);
        let (reply, events) = executor.wait_with_stream(&cx, &mut third).unwrap();
        assert_eq!(reply.id, Some(RequestId::Number(43)));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].params.as_ref().unwrap()["progressToken"], 43);
        assert_eq!(retained(), 0);

        // An unclaimed terminal owns its stream only until receipt expiry.
        let mut last = executor.execute(&cx, request(44)).unwrap();
        drive_typed(&executor, &cx, sized_progress(44, 1, 256)).unwrap();
        let reply = response(44, serde_json::json!({"content":[]}));
        drive_typed(&executor, &cx, reply).unwrap();
        assert_eq!(retained(), 256);
        let key = (last.request_id().clone(), last.generation());
        let expiry = executor.state.borrow().terminal_retention[&key].expires_at;
        executor.state.borrow_mut().prune_retained_terminals(expiry);
        assert_eq!(retained(), 0);
        assert!(last.take_stream_notifications().unwrap().is_empty());
    }

    #[test]
    fn request_stream_reads_respect_terminal_expiry_without_maintenance() {
        enum Read {
            Peek,
            Pop,
            Drain,
        }

        let cx = Cx::for_testing();
        for expired in [false, true] {
            for read in [Read::Peek, Read::Pop, Read::Drain] {
                let (transport, _peer) =
                    fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
                let executor = RequestExecutor::new(transport);
                let mut owner = executor.execute(&cx, request(41)).unwrap();
                let mut sibling = executor.execute(&cx, request(42)).unwrap();
                for id in [41, 42] {
                    let event = sized_progress(id, 1, 256);
                    executor.drive_frame(&cx, source_frame(event)).unwrap();
                    let reply = response(id, serde_json::json!({"content":[]}));
                    executor.drive_frame(&cx, source_frame(reply)).unwrap();
                }
                let key = (owner.request_id().clone(), owner.generation());
                let correlation = key.0.correlation_key().unwrap();
                {
                    let mut state = executor.state.borrow_mut();
                    assert_eq!(state.stream_notifications.bytes, 512);
                    if expired {
                        state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
                    }
                }
                match read {
                    Read::Peek => {
                        assert_eq!(owner.has_stream_notification(), !expired);
                        assert_eq!(owner.pop_stream_notification().is_some(), !expired);
                    }
                    Read::Pop => assert_eq!(owner.pop_stream_notification().is_some(), !expired),
                    Read::Drain => {
                        let events = owner.take_stream_notifications().unwrap();
                        assert_eq!(events.len(), usize::from(!expired));
                    }
                }
                {
                    let state = executor.state.borrow();
                    assert_eq!(state.completed.contains_key(&key), !expired);
                    assert!(state.tombstones.contains_key(&correlation));
                    assert_eq!(state.stream_notifications.bytes, 256);
                }
                let result = executor.try_take_response(&mut owner);
                if expired {
                    let error = result.unwrap_err();
                    assert!(error.message.contains("terminal result expired"));
                } else {
                    assert_eq!(result.unwrap().unwrap().id, Some(RequestId::Number(41)));
                }
                let (reply, events) = executor.wait_with_stream(&cx, &mut sibling).unwrap();
                assert_eq!(reply.id, Some(RequestId::Number(42)));
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].params.as_ref().unwrap()["progressToken"], 42);
                assert_eq!(executor.state.borrow().stream_notifications.bytes, 0);
            }
        }
    }

    #[test]
    fn executor_progress_queue_overflow_leaves_state_unchanged() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let mut execution = executor.execute(&cx, request(42)).expect("request commits");
        for progress in 0..=MAX_RETAINED_PEER_ACTIVITY {
            executor
                .state
                .borrow_mut()
                .transport
                .received
                .push_back(Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/progress",
                    Some(serde_json::json!({"progressToken": 42, "progress": progress})),
                ))));
        }
        for _ in 0..MAX_RETAINED_PEER_ACTIVITY {
            executor
                .drive(&cx)
                .expect("a bounded stream slot remains available");
        }
        let before = executor.pending_records();
        let prior = executor
            .state
            .borrow()
            .pending
            .values()
            .next()
            .unwrap()
            .last_progress
            .clone();
        assert!(
            executor.drive(&cx).is_err(),
            "one additional event exceeds stream capacity"
        );
        assert_eq!(
            executor.pending_records(),
            before,
            "a rejected event cannot reset idle"
        );
        assert_eq!(
            executor
                .state
                .borrow()
                .pending
                .values()
                .next()
                .unwrap()
                .last_progress,
            prior
        );
        assert_eq!(
            execution.take_stream_notifications().unwrap().len(),
            MAX_RETAINED_PEER_ACTIVITY
        );
        executor
            .state
            .borrow_mut()
            .transport
            .received
            .push_back(Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                "notifications/progress",
                Some(serde_json::json!({"progressToken": 42, "progress": MAX_RETAINED_PEER_ACTIVITY})),
            ))));
        executor
            .drive(&cx)
            .expect("the same rejected value is accepted after capacity returns");
        assert_eq!(execution.take_stream_notifications().unwrap().len(), 1);
    }

    #[test]
    fn sequential_progress_reservation_joins_executor_admission_without_owning_ingress() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let params = serde_json::json!({"_meta":{"progressToken":42}});
        let cancelled = McpRequestCancellation::new();
        cancelled.cancel();
        let error = executor
            .reserve_sequential_progress(&cx, &params, &cx, Some(&cancelled), None)
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        let error = executor
            .reserve_sequential_progress(&cx, &params, &cx, None, Some(Instant::now()))
            .unwrap_err();
        assert_eq!(
            error.data,
            Some(serde_json::json!({"timeoutSource":"absolute"}))
        );
        let owner = executor
            .reserve_sequential_progress(&cx, &params, &cx, None, None)
            .unwrap()
            .unwrap();
        let clone = executor.clone();
        let notification = JsonRpcRequest::notification(
            "notifications/progress",
            Some(serde_json::json!({"progressToken":42.0, "progress":1})),
        );
        assert!(!clone.owns_progress_notification(&notification));
        let mut alias = request(7);
        alias.params.as_mut().unwrap()["_meta"]["progressToken"] =
            serde_json::from_str("4.2e1").unwrap();
        let generation = executor.state.borrow().next_generation;
        let error = clone.execute(&cx, alias.clone()).unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert!(executor.pending_records().is_empty());
        assert_eq!(executor.state.borrow().next_generation, generation);
        assert!(executor.state.borrow().transport.sent.is_empty());
        let mut string = request(8);
        string.params.as_mut().unwrap()["_meta"]["progressToken"] = serde_json::json!("42");
        let _sibling = clone.execute(&cx, string).unwrap();
        assert!(!clone.owns_progress_notification(&notification));
        drop(owner);
        let successor = clone.execute(&cx, alias).unwrap();
        assert!(clone.owns_progress_notification(&notification));
        let error = executor
            .reserve_sequential_progress(&cx, &params, &cx, None, None)
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.pending_records().len(), 2);
        assert_eq!(executor.state.borrow().transport.sent.len(), 2);
        drop(successor);
        let _reuse = executor
            .reserve_sequential_progress(&cx, &params, &cx, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(executor.pending_records().len(), 1);
        assert!(!clone.owns_progress_notification(&notification));
        let state = executor.state.borrow();
        assert_eq!(state.transport.sent.len(), 3);
        let JsonRpcMessage::Request(control) = &state.transport.sent[2] else {
            panic!("expected a cancellation control");
        };
        assert_eq!(control.method, "notifications/cancelled");
        assert_eq!(control.params.as_ref().unwrap()["requestId"], 7);
    }

    #[test]
    fn executor_progress_tokens_reject_active_numeric_aliases_and_allow_terminal_reuse() {
        fn with_marker(id: i64, marker: &str) -> JsonRpcRequest {
            let mut request = request(id);
            request.params.as_mut().unwrap()["_meta"]["progressToken"] = Value::Number(
                marker
                    .parse::<serde_json::Number>()
                    .expect("valid JSON number"),
            );
            request
        }

        for (first, alias) in [
            ("1", "1.0"),
            ("1", "1e0"),
            ("0", "-0.0e+4"),
            ("0", "0e-9999"),
            ("9007199254740993", "9007199254740993e0"),
        ] {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
            let mut initial = executor
                .execute(&cx, with_marker(41, first))
                .expect("the first exact token owner commits");
            let before = executor.pending_records();
            let generation = executor.state.borrow().next_generation;
            let error = executor
                .execute(&cx, with_marker(42, alias))
                .expect_err("a numeric alias cannot create a second live token owner");
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert_eq!(executor.pending_records(), before);
            assert_eq!(executor.state.borrow().next_generation, generation);
            assert_eq!(executor.state.borrow().transport.sent.len(), 1);
            executor
                .cancel(&cx, &mut initial)
                .expect("the exact first owner is retired");
            let _successor = executor
                .execute(&cx, with_marker(42, alias))
                .expect("a retired progress token can serve another request ID");
            assert_eq!(executor.pending_records().len(), 1);
        }
    }

    #[test]
    fn external_frame_uses_decode_time_and_times_out_on_the_boundary() {
        let bytes = br#"{"jsonrpc":"2.0","id":41,"result":{"resultType":"complete"}}"#;
        for (before_deadline, service_first) in
            [(true, true), (false, true), (true, false), (false, false)]
        {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::with_result_peer_era(
                ScriptedTransport::new(std::iter::empty()),
                ResultPeerEra::Modern,
            );
            let mut owner = executor.execute(&cx, request(41)).unwrap();
            let frame = ReceivedTransportFrame::admit(bytes.as_slice()).unwrap();
            // Both routing turns start at or after expiry. Only the instant
            // observed by the elected reader differs, without wall-clock sleeps.
            let deadline = Instant::now();
            let key = RequestId::Number(41).correlation_key().unwrap();
            executor
                .state
                .borrow_mut()
                .pending
                .get_mut(&key)
                .unwrap()
                .record
                .idle_deadline = deadline;
            let observed = if before_deadline {
                deadline - Duration::from_nanos(1)
            } else {
                deadline
            };
            if service_first {
                executor.poll_timeouts_at(&cx, observed).unwrap();
            }
            let failure = executor
                .drive_frame_observed(&cx, frame, Some(observed))
                .unwrap();
            assert!(failure.is_none());
            let outcome = executor.try_take_response_with_raw_result(&mut owner);
            if before_deadline {
                let (response, source) = outcome.unwrap().unwrap();
                assert_eq!(response.id, Some(RequestId::Number(41)));
                assert_eq!(source.as_deref(), Some(r#"{"resultType":"complete"}"#));
            } else {
                let error = outcome.unwrap_err();
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert_eq!(
                    error.data,
                    Some(serde_json::json!({"timeoutSource":"idle"}))
                );
            }
        }
    }

    #[test]
    fn executor_wait_observes_timeout_before_receiving_sibling_frame() {
        for source_ingress in [false, true] {
            let sibling_response = response(42, serde_json::json!({"kind": "complete"}));
            let transport = if source_ingress {
                let source = serde_json::to_vec(&sibling_response).unwrap();
                ScriptedTransport::with_source_frames([Ok(ReceivedTransportFrame::admit(
                    source.into_boxed_slice(),
                )
                .unwrap())])
            } else {
                ScriptedTransport::new([Ok(sibling_response)])
            };
            let executor = RequestExecutor::with_source_frame_receiver(
                transport,
                ResultPeerEra::Legacy,
                source_ingress.then_some(receive_scripted_source_frame),
            );
            let cx = Cx::for_testing();
            let mut expired = executor.execute(&cx, request(41)).unwrap();
            let mut sibling = executor.execute(&cx, request(42)).unwrap();
            let key = RequestId::Number(41).correlation_key().unwrap();
            executor
                .state
                .borrow_mut()
                .pending
                .get_mut(&key)
                .unwrap()
                .record
                .idle_deadline = Instant::now();

            let error = executor
                .wait(&cx, &mut expired)
                .expect_err("idle timeout wins");
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            assert_eq!(
                error.data,
                Some(serde_json::json!({"timeoutSource": "idle"}))
            );
            {
                let state = executor.state.borrow();
                assert_eq!(
                    state.transport.received.len() + state.transport.received_frames.len(),
                    1,
                    "an expired waiter must not consume or block on a sibling's frame"
                );
            }
            assert_eq!(executor.pending_records().len(), 1);
            let result = executor
                .wait(&cx, &mut sibling)
                .expect("the sibling remains usable");
            assert_eq!(result.id, Some(RequestId::Number(42)));
            assert_eq!(executor.take_cancellation_events().len(), 1);
            assert!(executor.take_uncorrelated_responses().is_empty());
        }
    }

    #[test]
    fn executor_drive_expires_owner_before_routing_late_response() {
        struct DelayedTransport {
            receive_after: Option<Instant>,
            received: Option<Result<JsonRpcMessage, TransportError>>,
            sent: Vec<JsonRpcMessage>,
        }

        impl Transport for DelayedTransport {
            fn send(&mut self, _cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                self.sent.push(message.clone());
                Ok(())
            }

            fn recv(&mut self, _cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                if let Some(receive_after) = self.receive_after {
                    std::thread::sleep(receive_after.saturating_duration_since(Instant::now()));
                }
                self.received.take().unwrap_or(Err(TransportError::Closed))
            }

            fn close(&mut self, _cx: &Cx) -> Result<(), TransportError> {
                Ok(())
            }
        }

        for (late, failed_read) in [(false, false), (true, false), (true, true)] {
            let executor = RequestExecutor::new(DelayedTransport {
                receive_after: None,
                received: Some(if failed_read {
                    Err(TransportError::Closed)
                } else {
                    Ok(response(42, serde_json::json!({"kind": "complete"})))
                }),
                sent: Vec::new(),
            });
            let cx = Cx::for_testing();
            let policy = RequestTimeoutPolicy::new(Duration::from_secs(1), Duration::from_secs(2))
                .expect("finite receive test policy");
            let mut execution = executor
                .execute_with_timeout_policy(&cx, request(42), policy)
                .expect("request commits before the response-wait deadline");
            if late {
                let deadline = executor.pending_records()[0].idle_deadline;
                executor.state.borrow_mut().transport.receive_after =
                    Some(deadline + Duration::from_millis(1));
            }
            let drive_result = executor.drive(&cx);
            assert_eq!(drive_result.is_err(), failed_read);
            let outcome = executor.wait(&cx, &mut execution);
            if late {
                let error = outcome.expect_err("a post-deadline receive cannot replace timeout");
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert_eq!(
                    error.data,
                    Some(serde_json::json!({"timeoutSource": "idle"}))
                );
                assert_eq!(executor.take_cancellation_events().len(), 1);
                assert_eq!(executor.state.borrow().transport.sent.len(), 2);
            } else {
                assert_eq!(outcome.unwrap().id, Some(RequestId::Number(42)));
                assert!(executor.take_cancellation_events().is_empty());
                assert_eq!(executor.state.borrow().transport.sent.len(), 1);
            }
            assert!(executor.pending_records().is_empty());
            assert!(executor.take_uncorrelated_responses().is_empty());
        }
    }

    #[test]
    fn executor_wait_preserves_selected_timeout_when_control_send_fails() {
        for caller_cancelled in [false, true] {
            let cx = Cx::for_testing();
            let connection_cx = Cx::for_testing();
            let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
            let mut execution = executor.execute(&cx, request(41)).unwrap();
            let mut sibling = executor.execute(&connection_cx, request(42)).unwrap();
            executor.state.borrow_mut().transport.send_error = Some(std::io::ErrorKind::BrokenPipe);
            if caller_cancelled {
                cx.set_cancel_requested(true);
            } else {
                let key = RequestId::Number(41).correlation_key().unwrap();
                executor
                    .state
                    .borrow_mut()
                    .pending
                    .get_mut(&key)
                    .unwrap()
                    .record
                    .idle_deadline = Instant::now();
            }
            let error = executor
                .wait(&cx, &mut execution)
                .expect_err("local cancellation wins");
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            if !caller_cancelled {
                assert_eq!(
                    error.data,
                    Some(serde_json::json!({"timeoutSource": "idle"}))
                );
            }
            assert_eq!(executor.take_cancellation_events().len(), 1);
            if caller_cancelled {
                assert_eq!(executor.pending_records().len(), 1);
                executor
                    .poll_timeouts_at(&connection_cx, Instant::now())
                    .expect_err("the deferred control still exposes a real broken pipe");
            }
            assert_eq!(
                executor
                    .wait(&connection_cx, &mut sibling)
                    .expect_err("the sibling receives connection loss")
                    .code,
                McpErrorCode::InternalError,
            );
            assert!(executor.pending_records().is_empty());
            assert!(executor.terminal_records().is_empty());
        }
    }

    #[test]
    fn stopped_caller_cancellation_preserves_memory_transport_siblings() {
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        for stopped in [
            cancelled,
            Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(0)),
            Cx::for_testing_with_budget(asupersync::Budget::new().with_cost_quota(0)),
            Cx::for_testing_with_budget(
                asupersync::Budget::new().with_deadline(asupersync::Time::ZERO),
            ),
        ] {
            let connection_cx = Cx::for_testing();
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
            let executor = RequestExecutor::new(transport);
            let mut cancelled = executor.execute(&connection_cx, request(41)).unwrap();
            let mut sibling = executor.execute(&connection_cx, request(42)).unwrap();
            for expected in [41, 42] {
                let JsonRpcMessage::Request(received) = peer.recv(&connection_cx).unwrap() else {
                    panic!("the two application requests reach the real peer");
                };
                assert_eq!(received.id, Some(RequestId::Number(expected)));
            }
            let error = executor.wait(&stopped, &mut cancelled).unwrap_err();
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            assert_eq!(executor.pending_records().len(), 1);
            assert!(executor.state.borrow().terminal_error.get().is_none());
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            executor
                .poll_timeouts_at(&stopped, Instant::now())
                .expect("a stopped service turn leaves cancellation queued");
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            assert!(executor.state.borrow().terminal_error.get().is_none());

            peer.send(
                &connection_cx,
                &response(41, serde_json::json!({"late": true})),
            )
            .unwrap();
            peer.send(
                &connection_cx,
                &response(42, serde_json::json!({"sibling": true})),
            )
            .unwrap();
            let received = executor
                .wait(&connection_cx, &mut sibling)
                .expect("live connection service flushes control and retains the sibling result");
            assert_eq!(received.id, Some(RequestId::Number(42)));
            assert!(executor.take_uncorrelated_responses().is_empty());
            assert!(executor.state.borrow().deferred_cancellations.is_empty());
            let next = executor.execute(&connection_cx, request(43)).unwrap();
            let JsonRpcMessage::Request(control) = peer.recv(&connection_cx).unwrap() else {
                panic!("the deferred cancellation reaches the peer exactly once");
            };
            assert!(control.is_notification());
            assert_eq!(control.method, "notifications/cancelled");
            assert_eq!(control.params.as_ref().unwrap()["requestId"], 41);
            let JsonRpcMessage::Request(application) = peer.recv(&connection_cx).unwrap() else {
                panic!("the next application request follows the single cancellation");
            };
            assert_eq!(application.id, Some(RequestId::Number(43)));
            assert_eq!(executor.take_cancellation_events().len(), 1);
            assert!(stopped.checkpoint().is_err());
            drop(next);
        }
    }

    mod send_admission {
        use super::*;
        use fastmcp_transport::StdioTransport;
        use fastmcp_transport::memory::{
            MemoryTransport, MemoryTransportBuilder, create_memory_transport_pair_with_capacity,
        };
        use std::future::Future;
        use std::io::{self, Cursor, Write};
        use std::pin::pin;
        use std::task::{Context, Waker};

        /// Stop only after executor admission, immediately before the real
        /// transport's reservation. Only the inconsistent-receipt negative
        /// control overrides the real transport's publication result.
        struct SendAdmissionProbe<T> {
            inner: T,
            cancel_next: bool,
            false_refusal: Option<TransportSendError>,
            attempts: usize,
        }

        impl<T> SendAdmissionProbe<T> {
            fn new(inner: T) -> Self {
                Self {
                    inner,
                    cancel_next: false,
                    false_refusal: None,
                    attempts: 0,
                }
            }

            fn begin_send(&mut self, cx: &Cx) {
                self.attempts += 1;
                if std::mem::take(&mut self.cancel_next) {
                    assert!(cx.checkpoint().is_ok(), "the admitted caller starts live");
                    cx.set_cancel_requested(true);
                }
            }
        }

        impl<T: Transport> Transport for SendAdmissionProbe<T> {
            fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                self.begin_send(cx);
                self.inner.send(cx, message)
            }

            fn send_with_commit_status(
                &mut self,
                cx: &Cx,
                message: &JsonRpcMessage,
            ) -> Result<(), TransportSendError> {
                self.begin_send(cx);
                if let Some(error) = self.false_refusal.take() {
                    return Err(error);
                }
                self.inner.send_with_commit_status(cx, message)
            }

            fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                self.inner.recv(cx)
            }

            fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
                self.inner.close(cx)
            }
        }

        fn notification() -> JsonRpcRequest {
            JsonRpcRequest::notification("example/changed", Some(serde_json::json!({"value": 37})))
        }

        fn complete(id: i64) -> JsonRpcResponse {
            JsonRpcResponse::success(
                RequestId::Number(id),
                serde_json::json!({
                    "resultType": "complete",
                    "content": [{"type": "text", "text": format!("owner-{id}")}],
                    "isError": false,
                }),
            )
        }

        pub(super) fn assert_request(actual: JsonRpcMessage, expected: JsonRpcRequest) {
            let JsonRpcMessage::Request(actual) = actual else {
                panic!("the peer must receive a request or notification");
            };
            assert_eq!(
                serde_json::to_string(&actual).unwrap(),
                serde_json::to_string(&expected).unwrap()
            );
        }

        fn application_send<T: Transport>(
            executor: &RequestExecutor<T>,
            cx: &Cx,
            as_notification: bool,
        ) -> McpResult<()> {
            if as_notification {
                executor.send_notification(cx, notification())
            } else {
                executor.execute(cx, request(3)).map(drop)
            }
        }

        fn pending<T: Transport>(executor: &RequestExecutor<T>) -> Vec<PendingRequestRecord> {
            let mut records = executor.pending_records();
            records.sort_by_key(|record| record.execution_generation);
            records
        }

        fn assert_uncommitted<T: Transport>(
            executor: &RequestExecutor<T>,
            before: &[PendingRequestRecord],
        ) {
            assert_eq!(pending(executor).as_slice(), before);
            let state = executor.state.borrow();
            assert_eq!(state.next_generation, 2);
            assert!(state.terminal_error.get().is_none());
            assert!(state.completed.is_empty());
            assert!(state.terminal_records.is_empty());
            assert!(state.tombstones.is_empty());
            assert!(state.cancellation_events.is_empty());
            assert_eq!(state.deferred_control_count(), 0);
        }

        fn assert_connection_failed<T: Transport>(executor: &RequestExecutor<T>) {
            assert!(executor.terminal_error().is_some());
            assert!(executor.pending_records().is_empty());
            let records = executor.terminal_records();
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|record| {
                record.terminal_reason == ExecutionTerminalReason::ConnectionLost
            }));
            assert_eq!(executor.state.borrow().next_generation, 2);
        }

        pub(super) fn assert_memory_empty(peer: &mut MemoryTransport, cx: &Cx) {
            let mut receive = pin!(peer.recv_async(cx));
            assert!(
                receive
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending(),
                "an unsent frame must not reach the peer"
            );
        }

        pub(super) fn take_queued(peer: &mut MemoryTransport, cx: &Cx) -> JsonRpcMessage {
            let mut receive = pin!(peer.recv_async(cx));
            let std::task::Poll::Ready(Ok(message)) = receive
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("a committed frame must be immediately available");
            };
            message
        }

        pub(super) fn assert_cancellation(peer: &mut MemoryTransport, cx: &Cx, id: i64) {
            let JsonRpcMessage::Request(control) = take_queued(peer, cx) else {
                panic!("expected one cancellation notification");
            };
            assert!(control.is_notification());
            assert_eq!(control.method, "notifications/cancelled");
            assert_eq!(control.params.unwrap()["requestId"], id);
        }

        #[test]
        #[cfg(feature = "tasks")]
        fn task_listener_overflow_keeps_protocol_failure_across_control_disconnect() {
            let cx = Cx::for_testing();
            let task = TaskId::parse("task-overflow").unwrap();
            for disconnect in [false, true] {
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(2);
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let listen = tasks_subscription_request(1, &task);
                let mut listener = executor
                    .execute_tasks_subscription(&cx, listen.clone())
                    .unwrap();
                let mut sibling = executor.execute(&cx, request(2)).unwrap();
                assert_request(take_queued(&mut peer, &cx), listen);
                assert_request(take_queued(&mut peer, &cx), request(2));
                let ack = tasks_subscription_acknowledgement(1, &task);
                executor.drive_frame(&cx, source_frame(ack)).unwrap();
                let event = || source_frame(tasks_status_notification(1, &task));
                for _ in 0..MAX_TASK_SUBSCRIPTION_QUEUED_EVENTS {
                    executor.drive_frame(&cx, event()).unwrap();
                }
                let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
                assert!(bytes.load(Ordering::Acquire) > 0);
                assert!(listener.terminal_reason().is_none());
                if disconnect {
                    peer.close(&cx).unwrap();
                }
                let overflow = executor.drive_frame(&cx, event());
                assert_eq!(bytes.load(Ordering::Acquire), 0);
                let terminal = executor
                    .terminal_records()
                    .into_iter()
                    .find(|record| record.terminal_reason == ExecutionTerminalReason::PeerProtocol)
                    .unwrap();
                assert_eq!(terminal.terminal_state, ExecutionTerminalState::Failed);
                assert_eq!(terminal.cancellation_transport_attempts, 1);
                let error = executor
                    .try_take_tasks_subscription_terminal(&mut listener)
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::InternalError);
                assert_eq!(error.message, "Tasks subscription event queue is full");
                if disconnect {
                    let loss = overflow.unwrap_err();
                    assert_eq!(
                        sibling.terminal_reason(),
                        Some(ExecutionTerminalReason::ConnectionLost)
                    );
                    let error = executor.try_take_response(&mut sibling).unwrap_err();
                    assert_eq!(error.message, loss.message);
                } else {
                    overflow.unwrap();
                    assert_cancellation(&mut peer, &cx, 1);
                    assert_memory_empty(&mut peer, &cx);
                    executor
                        .drive_frame(&cx, source_frame(JsonRpcMessage::Response(complete(2))))
                        .unwrap();
                    let reply = executor.try_take_response(&mut sibling).unwrap();
                    assert_eq!(reply, Some(complete(2)));
                }
                assert!(executor.terminal_records().is_empty());
            }
        }

        #[test]
        fn explicit_cancel_disconnect_preserves_elapsed_siblings() {
            let cx = Cx::for_testing();
            for elapsed in [None, Some("idle"), Some("absolute")] {
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(3);
                let executor = RequestExecutor::new(transport);
                let mut cancelled = executor.execute(&cx, request(1)).unwrap();
                let mut timed = executor.execute(&cx, request(2)).unwrap();
                let mut live = executor.execute(&cx, request(3)).unwrap();
                for id in 1..=3 {
                    assert_request(take_queued(&mut peer, &cx), request(id));
                }
                if let Some(source) = elapsed {
                    let key = timed.request_id().correlation_key().unwrap();
                    let mut state = executor.state.borrow_mut();
                    let record = &mut state.pending.get_mut(&key).unwrap().record;
                    record.idle_deadline = Instant::now();
                    if source == "absolute" {
                        record.absolute_deadline = record.idle_deadline;
                    }
                }
                peer.close(&cx).unwrap();
                let loss = executor.cancel(&cx, &mut cancelled).unwrap_err();
                assert_eq!(
                    cancelled.terminal_reason(),
                    Some(ExecutionTerminalReason::CallerCancelled)
                );
                let error = executor.try_take_response(&mut cancelled).unwrap_err();
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert!(error.data.is_none());
                assert_eq!(
                    live.terminal_reason(),
                    Some(ExecutionTerminalReason::ConnectionLost)
                );
                let sibling = executor.try_take_response(&mut live).unwrap_err();
                assert_eq!(sibling.message, loss.message);
                let other = executor.try_take_response(&mut timed).unwrap_err();
                if let Some(source) = elapsed {
                    assert_eq!(other.code, McpErrorCode::RequestCancelled);
                    assert_eq!(other.data, Some(serde_json::json!({"timeoutSource": source})));
                } else {
                    assert_eq!(other.message, loss.message);
                }
                assert_eq!(executor.state.borrow().deferred_control_count(), 0);
                assert!(executor.terminal_records().is_empty());
            }
        }

        #[test]
        fn explicit_cancel_does_not_flush_older_controls_or_send_for_siblings() {
            let cx = Cx::for_testing();
            for queued in [false, true] {
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(4);
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let mut first = executor.execute(&cx, request(1)).unwrap();
                let mut second = executor.execute(&cx, request(2)).unwrap();
                let mut timed = executor.execute(&cx, request(3)).unwrap();
                let mut live = executor.execute(&cx, request(4)).unwrap();
                for id in 1..=4 {
                    assert_request(take_queued(&mut peer, &cx), request(id));
                }
                let stopped = Cx::for_testing();
                stopped.set_cancel_requested(true);
                let service = if queued { &stopped } else { &cx };
                executor.cancel(service, &mut first).unwrap();
                if !queued {
                    assert_cancellation(&mut peer, &cx, 1);
                }
                {
                    let key = timed.request_id().correlation_key().unwrap();
                    let mut state = executor.state.borrow_mut();
                    state.pending.get_mut(&key).unwrap().record.idle_deadline = Instant::now();
                }
                executor.cancel(&cx, &mut second).unwrap();
                if !queued {
                    assert_cancellation(&mut peer, &cx, 2);
                }
                assert_memory_empty(&mut peer, &cx);
                executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
                if queued {
                    assert_cancellation(&mut peer, &cx, 1);
                    assert_cancellation(&mut peer, &cx, 2);
                }
                assert_cancellation(&mut peer, &cx, 3);
                assert_memory_empty(&mut peer, &cx);
                for owner in [&mut first, &mut second] {
                    let error = executor.try_take_response(owner).unwrap_err();
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                    assert!(error.data.is_none());
                }
                let timeout = executor.try_take_response(&mut timed).unwrap_err();
                assert_eq!(timeout.data, Some(serde_json::json!({"timeoutSource": "idle"})));
                peer.send(&cx, &JsonRpcMessage::Response(complete(4)))
                    .unwrap();
                assert_eq!(executor.wait(&cx, &mut live).unwrap(), complete(4));
                assert_memory_empty(&mut peer, &cx);
                assert!(executor.terminal_records().is_empty());
            }
        }

        #[test]
        fn dropped_control_cannot_replace_an_elapsed_deadline() {
            let cx = Cx::for_testing();
            for contended in [false, true] {
                for elapsed in [false, true] {
                    let (transport, mut peer) = create_memory_transport_pair_with_capacity(3);
                    let executor =
                        RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                    let limit = Duration::from_secs(10);
                    let policy = RequestTimeoutPolicy::new(limit, limit).unwrap();
                    let mut target = executor
                        .execute_with_timeout_policy(&cx, request(1), policy)
                        .unwrap();
                    let deadline = executor.pending_records()[0].absolute_deadline;
                    let mut live = executor.execute(&cx, request(2)).unwrap();
                    let abandoned = executor.execute(&cx, request(3)).unwrap();
                    // A contended drop leaves the flag for the next turn.
                    // An uncontended drop queues its control immediately.
                    let guard = contended.then(|| executor.state.borrow_mut());
                    drop(abandoned);
                    drop(guard);
                    for id in 1..=3 {
                        assert_request(take_queued(&mut peer, &cx), request(id));
                    }
                    peer.close(&cx).unwrap();
                    let at = if elapsed {
                        deadline
                    } else {
                        deadline - Duration::from_nanos(1)
                    };
                    let loss = executor.poll_timeouts_at(&cx, at).unwrap_err();
                    assert_eq!(loss.code, McpErrorCode::InternalError);
                    let lost = Some(ExecutionTerminalReason::ConnectionLost);
                    assert_eq!(live.terminal_reason(), lost);
                    let sibling = executor.try_take_response(&mut live).unwrap_err();
                    assert_eq!(sibling.message, loss.message);
                    let mut events = executor.take_cancellation_events().into_iter();
                    let dropped = events.next().unwrap();
                    assert_eq!(dropped.request_id, RequestId::Number(3));
                    assert_eq!(dropped.reason, ExecutionTerminalReason::CallerDropped);
                    if elapsed {
                        let timeout = events.next().unwrap();
                        assert_eq!(timeout.request_id, RequestId::Number(1));
                        assert_eq!(timeout.reason, ExecutionTerminalReason::AbsoluteTimeout);
                        let records = executor.terminal_records();
                        assert_eq!(records.len(), 1);
                        assert_eq!(records[0].cancellation_transport_attempts, 0);
                        let error = executor.wait(&cx, &mut target).unwrap_err();
                        assert_eq!(error.code, McpErrorCode::RequestCancelled);
                        assert_eq!(
                            error.data,
                            Some(serde_json::json!({"timeoutSource": "absolute"}))
                        );
                    } else {
                        assert_eq!(target.terminal_reason(), lost);
                        let error = executor.wait(&cx, &mut target).unwrap_err();
                        assert_eq!(error.message, loss.message);
                    }
                    assert!(events.next().is_none());
                    assert!(executor.terminal_records().is_empty());
                    assert_eq!(executor.state.borrow().deferred_control_count(), 0);
                }
            }
        }

        #[test]
        fn prior_cancellation_backpressure_preserves_timeout_and_fifo() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(3);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let idle = Duration::from_secs(10);
            let policy = RequestTimeoutPolicy::new(idle, Duration::from_secs(20)).unwrap();
            let mut timed = executor
                .execute_with_timeout_policy(&cx, request(1), policy)
                .unwrap();
            let at = executor.pending_records()[0].idle_deadline;
            let mut live = executor.execute(&cx, request(2)).unwrap();
            let abandoned = executor.execute(&cx, request(3)).unwrap();
            drop(abandoned);
            executor.poll_timeouts_at(&cx, at).unwrap();
            assert_eq!(executor.state.borrow().deferred_control_count(), 2);
            assert_eq!(executor.pending_records().len(), 1);
            let timeout = executor.try_take_response(&mut timed).unwrap_err();
            assert_eq!(timeout.code, McpErrorCode::RequestCancelled);
            assert_eq!(timeout.data, Some(serde_json::json!({"timeoutSource": "idle"})));
            for id in 1..=3 {
                assert_request(take_queued(&mut peer, &cx), request(id));
            }
            executor.poll_timeouts_at(&cx, at).unwrap();
            assert_cancellation(&mut peer, &cx, 3);
            assert_cancellation(&mut peer, &cx, 1);
            peer.send(&cx, &JsonRpcMessage::Response(complete(2)))
                .unwrap();
            assert_eq!(executor.wait(&cx, &mut live).unwrap(), complete(2));
            assert_memory_empty(&mut peer, &cx);
            assert!(executor.terminal_error().is_none());
        }

        #[test]
        fn full_memory_cancellation_keeps_siblings_and_flushes_in_order() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(3);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut first = executor.execute(&cx, request(1)).unwrap();
            let mut second = executor.execute(&cx, request(2)).unwrap();
            let mut live = executor.execute(&cx, request(3)).unwrap();
            executor.cancel(&cx, &mut first).unwrap();
            executor.cancel(&cx, &mut second).unwrap();
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 2);
            assert_eq!(executor.pending_records().len(), 1);
            assert!(executor.terminal_error().is_none());
            assert_eq!(executor.take_cancellation_events().len(), 2);
            // Still full. One service turn must yield on the same head.
            executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
            {
                let state = executor.state.borrow();
                let attempts = |id, generation| {
                    state.terminal_records[&(RequestId::Number(id), generation)]
                        .cancellation_transport_attempts
                };
                assert_eq!(attempts(1, first.generation()), 2);
                assert_eq!(attempts(2, second.generation()), 0);
            }
            for owner in [&mut first, &mut second] {
                assert_eq!(
                    executor.try_take_response(owner).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
            }
            // One free slot can hold only the first control. The second
            // refusal must retain its place even after consuming its receipt.
            assert_request(take_queued(&mut peer, &cx), request(1));
            executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            for id in [2, 3] {
                assert_request(take_queued(&mut peer, &cx), request(id));
            }
            peer.send(&cx, &JsonRpcMessage::Response(complete(3)))
                .unwrap();
            assert_eq!(executor.wait(&cx, &mut live).unwrap(), complete(3));
            assert_cancellation(&mut peer, &cx, 1);
            assert_cancellation(&mut peer, &cx, 2);
            assert_memory_empty(&mut peer, &cx);
            assert!(executor.take_cancellation_events().is_empty());
            assert!(executor.state.borrow().deferred_cancellations.is_empty());
        }

        #[test]
        fn full_memory_cancellation_allows_admitted_response_and_blocks_new_traffic() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let abandoned = executor.execute(&cx, request(1)).unwrap();
            let mut live = executor.execute(&cx, request(2)).unwrap();
            drop(abandoned);
            assert!(executor.execute(&cx, request(3)).is_err());
            assert!(executor.send_notification(&cx, notification()).is_err());
            assert_eq!(executor.state.borrow().next_generation, 2);
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            executor
                .drive_frame(&cx, admitted(&JsonRpcMessage::Response(complete(2))))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut live).unwrap(),
                Some(complete(2))
            );
            assert!(executor.terminal_error().is_none());
            for id in [1, 2] {
                assert_request(take_queued(&mut peer, &cx), request(id));
            }
            let next = executor.execute(&cx, request(3)).unwrap();
            assert_eq!(next.generation(), 3);
            assert_cancellation(&mut peer, &cx, 1);
            assert_request(take_queued(&mut peer, &cx), request(3));
            assert_memory_empty(&mut peer, &cx);
        }

        #[test]
        fn full_memory_shutdown_reports_unsent_cancellation_once() {
            for deferred in [false, true] {
                let cx = Cx::for_testing();
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
                let executor = RequestExecutor::new(transport);
                let mut first = executor.execute(&cx, request(1)).unwrap();
                if deferred {
                    executor.cancel(&cx, &mut first).unwrap();
                }
                let error = executor.shutdown(&cx).unwrap_err();
                assert_eq!(executor.shutdown(&cx).unwrap_err().message, error.message);
                assert_eq!(executor.take_cancellation_events().len(), 1);
                assert!(executor.state.borrow().deferred_cancellations.is_empty());
                assert_request(take_queued(&mut peer, &cx), request(1));
                assert!(matches!(peer.recv(&cx), Err(TransportError::Closed)));
            }
        }

        #[test]
        fn full_memory_queue_preserves_siblings_and_allows_exact_retry() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut first = executor.execute(&cx, request(1)).unwrap();
            let mut second = executor.execute(&cx, request(2)).unwrap();
            let before = pending(&executor);
            for as_notification in [true, false] {
                let error = application_send(&executor, &cx, as_notification).unwrap_err();
                assert!(error.message.contains("memory transport queue is full"));
                assert_uncommitted(&executor, &before);
            }
            for id in [1, 2] {
                assert_request(take_queued(&mut peer, &cx), request(id));
            }
            assert_memory_empty(&mut peer, &cx);
            executor.send_notification(&cx, notification()).unwrap();
            let mut third = executor.execute(&cx, request(3)).unwrap();
            assert_eq!(third.generation(), 3);
            assert_request(take_queued(&mut peer, &cx), notification());
            assert_request(take_queued(&mut peer, &cx), request(3));
            assert_memory_empty(&mut peer, &cx);
            for id in [2, 1] {
                peer.send(&cx, &JsonRpcMessage::Response(complete(id)))
                    .unwrap();
            }
            assert_eq!(executor.wait(&cx, &mut first).unwrap(), complete(1));
            assert_eq!(executor.wait(&cx, &mut second).unwrap(), complete(2));
            peer.send(&cx, &JsonRpcMessage::Response(complete(3)))
                .unwrap();
            assert_eq!(executor.wait(&cx, &mut third).unwrap(), complete(3));
        }

        #[test]
        fn reverse_reply_services_elapsed_owners_before_writing() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::new(transport);
            let mut timed = executor.execute(&cx, request(1)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(1));
            let abandoned = executor.execute(&cx, request(2)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(2));
            peer.send(&cx, &legacy_reverse_request(700)).unwrap();
            executor.drive(&cx).unwrap();
            let reverse = executor.take_reverse_requests().pop().unwrap();
            {
                let mut state = executor.state.borrow_mut();
                let key = timed.request_id().correlation_key().unwrap();
                state.pending.get_mut(&key).unwrap().record.idle_deadline = Instant::now();
                // Leave the owner flag for the reply turn to discover.
                drop(abandoned);
                assert!(state.deferred_cancellations.is_empty());
            }

            // Even a matching wire ID on another connection grants no
            // authority to flush controls or retire an owner here.
            let (foreign_transport, mut foreign_peer) =
                create_memory_transport_pair_with_capacity(1);
            let foreign = RequestExecutor::new(foreign_transport);
            foreign_peer.send(&cx, &legacy_reverse_request(700)).unwrap();
            foreign.drive(&cx).unwrap();
            let other = foreign.take_reverse_requests().pop().unwrap();
            let reply = |owner| executor.respond_to_reverse_request(&cx, owner, Value::Null);
            assert_eq!(reply(&other).unwrap_err().code, McpErrorCode::InvalidRequest);
            assert!(timed.terminal_reason().is_none());
            assert_memory_empty(&mut peer, &cx);

            // Capacity one forces a retry for each preceding control.
            for id in [2, 1] {
                assert!(reply(&reverse).is_err());
                assert!(reverse.cancellation().is_open());
                assert!(executor.terminal_error().is_none());
                assert_cancellation(&mut peer, &cx, id);
            }
            reply(&reverse).unwrap();
            assert!(!reverse.cancellation().is_open());
            let JsonRpcMessage::Response(response) = take_queued(&mut peer, &cx) else {
                panic!("the third turn must answer the reverse request");
            };
            assert_eq!(response.id, Some(RequestId::Number(700)));
            assert!(reply(&reverse).is_err());
            assert_memory_empty(&mut peer, &cx);
            let timeout = executor.try_take_response(&mut timed).unwrap_err();
            assert_eq!(timeout.data, Some(serde_json::json!({"timeoutSource": "idle"})));
        }

        #[test]
        fn deferred_disconnect_preserves_elapsed_owners_on_reverse_reply_and_shutdown() {
            let cx = Cx::for_testing();
            for shutdown in [false, true] {
                for elapsed in [false, true] {
                    let (transport, mut peer) = create_memory_transport_pair_with_capacity(3);
                    let executor = RequestExecutor::new(transport);
                    let mut target = executor.execute(&cx, request(1)).unwrap();
                    let mut sibling = executor.execute(&cx, request(2)).unwrap();
                    let abandoned = executor.execute(&cx, request(3)).unwrap();
                    for id in 1..=3 {
                        assert_request(take_queued(&mut peer, &cx), request(id));
                    }
                    peer.send(&cx, &legacy_reverse_request(700)).unwrap();
                    executor.drive(&cx).unwrap();
                    let reverse = executor.take_reverse_requests().pop().unwrap();
                    drop(abandoned);
                    if elapsed {
                        let key = target.request_id().correlation_key().unwrap();
                        let mut state = executor.state.borrow_mut();
                        let record = &mut state.pending.get_mut(&key).unwrap().record;
                        record.absolute_deadline = Instant::now();
                        record.idle_deadline = record.absolute_deadline;
                    }
                    peer.close(&cx).unwrap();
                    let failure = if shutdown {
                        let first = executor.shutdown(&cx).unwrap_err();
                        assert_eq!(executor.shutdown(&cx).unwrap_err().message, first.message);
                        first
                    } else {
                        executor
                            .respond_to_reverse_request(&cx, &reverse, Value::Null)
                            .unwrap_err()
                    };
                    assert!(!reverse.cancellation().is_open());
                    assert_eq!(executor.state.borrow().deferred_control_count(), 0);
                    let lost = executor.try_take_response(&mut sibling).unwrap_err();
                    assert_eq!(lost.message, failure.message);
                    let result = executor.try_take_response(&mut target).unwrap_err();
                    if elapsed {
                        assert_eq!(result.code, McpErrorCode::RequestCancelled);
                        assert_eq!(
                            result.data,
                            Some(serde_json::json!({"timeoutSource": "absolute"}))
                        );
                    } else {
                        assert_eq!(result.message, failure.message);
                    }
                    assert!(executor.terminal_records().is_empty());
                }
            }
        }

        #[test]
        fn legacy_reverse_reply_retries_only_proven_memory_backpressure() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Legacy2024);
            let _owner = executor.execute(&cx, request(1)).unwrap();
            let before = pending(&executor);
            peer.send(&cx, &legacy_reverse_request(700)).unwrap();
            executor.drive(&cx).unwrap();
            let reverse = executor.take_reverse_requests().pop().unwrap();
            let respond = || {
                executor.respond_to_reverse_request(&cx, &reverse, serde_json::json!({"ok": true}))
            };
            assert!(respond().is_err());
            assert!(reverse.cancellation().is_open());
            assert_eq!(pending(&executor), before);
            assert!(executor.terminal_error().is_none());
            assert_request(take_queued(&mut peer, &cx), request(1));
            respond().unwrap();
            assert!(!reverse.cancellation().is_open());
            let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &cx) else {
                panic!("the retained callback must send its response");
            };
            assert_eq!(reply.id, Some(RequestId::Number(700)));
            assert_eq!(reply.result, Some(serde_json::json!({"ok": true})));
            assert!(respond().is_err());
            assert_memory_empty(&mut peer, &cx);
        }

        fn admitted(message: &JsonRpcMessage) -> ReceivedTransportFrame {
            ReceivedTransportFrame::admit(serde_json::to_vec(message).unwrap()).unwrap()
        }

        fn assert_rejection(peer: &mut MemoryTransport, cx: &Cx, id: i64) {
            let JsonRpcMessage::Response(reply) = take_queued(peer, cx) else {
                panic!("expected an automatic rejection for the peer request");
            };
            assert_eq!(reply.id, Some(RequestId::Number(id)));
            assert_eq!(
                reply.error.unwrap().code.as_i32(),
                Some(i32::from(McpErrorCode::MethodNotFound))
            );
        }

        #[test]
        fn automatic_reply_codec_failure_retires_immediate_and_deferred_controls() {
            let cx = Cx::for_testing();
            let stopped = Cx::for_testing();
            stopped.set_cancel_requested(true);
            let rejection = JsonRpcResponse::error(
                Some(RequestId::Number(700)),
                McpError::method_not_found("sampling/createMessage").into(),
            );
            let encoded = fastmcp_transport::Codec::new()
                .encode_response(&rejection)
                .unwrap();
            let size = encoded.len() - 1; // The framing LF is outside the document limit.
            for deferred in [false, true] {
                for limit in [size, size - 1] {
                    let (transport, mut peer) = MemoryTransportBuilder::new()
                        .max_message_size(limit)
                        .build();
                    let executor = RequestExecutor::with_protocol_era(
                        SendAdmissionProbe::new(transport),
                        ProtocolEra::Modern2026,
                    );
                    let ping = JsonRpcRequest::new("ping", None, 1i64);
                    let mut owner = executor.execute(&cx, ping.clone()).unwrap();
                    assert_request(take_queued(&mut peer, &cx), ping);
                    let frame = admitted(&legacy_reverse_request(700));
                    let result = if deferred {
                        executor.drive_frame(&stopped, frame).unwrap();
                        assert_eq!(executor.state.borrow().deferred_rejections.len(), 1);
                        assert_memory_empty(&mut peer, &cx);
                        executor.poll_timeouts_at(&cx, Instant::now())
                    } else {
                        executor.drive_frame(&cx, frame)
                    };
                    if limit == size {
                        result.unwrap();
                        assert_rejection(&mut peer, &cx, 700);
                        assert!(executor.terminal_error().is_none());
                        assert!(executor.try_take_response(&mut owner).unwrap().is_none());
                    } else {
                        let error = result.unwrap_err();
                        assert_eq!(error.message, crate::TRANSPORT_CODEC_ERROR);
                        assert!(executor.terminal_error().is_some());
                        assert_eq!(
                            executor.try_take_response(&mut owner).unwrap_err().message,
                            error.message
                        );
                    }
                    assert!(executor.state.borrow().deferred_rejections.is_empty());
                    executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
                    assert_eq!(executor.state.borrow().transport.attempts, 2);
                    assert_memory_empty(&mut peer, &cx);
                }
            }
        }

        #[test]
        fn caller_owned_codec_refusals_allow_corrected_application_and_reverse_results() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = MemoryTransportBuilder::new().max_message_size(256).build();
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Legacy2024);
            let _sibling = executor.execute(&cx, request(1)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(1));
            let before = pending(&executor);
            let oversized = serde_json::json!({"text": "x".repeat(256)});
            let mut invalid = request(2);
            invalid.params = Some(oversized.clone());
            assert_eq!(
                executor.execute(&cx, invalid).unwrap_err().message,
                crate::TRANSPORT_CODEC_ERROR
            );
            executor
                .drive_frame(&cx, admitted(&legacy_reverse_request(700)))
                .unwrap();
            let reverse = executor.take_reverse_requests().pop().unwrap();
            assert_eq!(
                executor
                    .respond_to_reverse_request(&cx, &reverse, oversized)
                    .unwrap_err()
                    .message,
                crate::TRANSPORT_CODEC_ERROR
            );
            assert!(reverse.cancellation().is_open());
            assert_eq!(pending(&executor), before);
            assert!(executor.terminal_error().is_none());
            assert_memory_empty(&mut peer, &cx);
            executor
                .respond_to_reverse_request(&cx, &reverse, Value::Null)
                .unwrap();
            let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &cx) else {
                panic!("corrected result reaches the original peer");
            };
            assert_eq!(reply.id, Some(RequestId::Number(700)));
            assert_eq!(reply.result, Some(Value::Null));
            let corrected = executor.execute(&cx, request(2)).unwrap();
            assert_eq!(corrected.generation(), 2);
            assert_request(take_queued(&mut peer, &cx), request(2));
            assert_memory_empty(&mut peer, &cx);
        }

        #[test]
        fn reverse_reply_checks_stopped_callers_before_entering_the_transport() {
            let live = Cx::for_testing();
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::new(SendAdmissionProbe::new(transport));
            let _sibling = executor.execute(&live, request(1)).unwrap();
            assert_request(take_queued(&mut peer, &live), request(1));
            let before = pending(&executor);
            peer.send(&live, &legacy_reverse_request(700)).unwrap();
            executor.drive(&live).unwrap();
            let reverse = executor.take_reverse_requests().pop().unwrap();
            let respond = |cx: &Cx| executor.respond_to_reverse_request(cx, &reverse, Value::Null);
            for stopped in [
                cancelled,
                Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(0)),
            ] {
                assert_eq!(
                    respond(&stopped).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(executor.state.borrow().transport.attempts, 1);
                assert!(reverse.cancellation().is_open());
                assert_eq!(pending(&executor), before);
                assert_memory_empty(&mut peer, &live);
            }
            respond(&live).unwrap();
            assert!(respond(&live).is_err());
            assert_eq!(executor.state.borrow().transport.attempts, 2);
            let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &live) else {
                panic!("the peer must receive its reply");
            };
            assert_eq!(reply.id, Some(RequestId::Number(700)));
            assert_eq!(pending(&executor), before);
            assert_memory_empty(&mut peer, &live);
        }

        #[test]
        fn stopped_reverse_send_preserves_owner_and_sibling_until_live_retry() {
            let live = Cx::for_testing();
            let caller = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::with_protocol_era(
                SendAdmissionProbe::new(transport),
                ProtocolEra::Legacy2024,
            );
            let _sibling = executor.execute(&live, request(1)).unwrap();
            assert_request(take_queued(&mut peer, &live), request(1));
            let before = pending(&executor);
            executor
                .drive_frame(&live, admitted(&legacy_reverse_request(700)))
                .unwrap();
            let reverse = executor.take_reverse_requests().pop().unwrap();
            executor.state.borrow_mut().transport.cancel_next = true;
            let respond = |cx: &Cx| executor.respond_to_reverse_request(cx, &reverse, Value::Null);
            assert_eq!(
                respond(&caller).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert!(caller.checkpoint().is_err());
            assert!(reverse.cancellation().is_open());
            assert_eq!(pending(&executor), before);
            assert_memory_empty(&mut peer, &live);
            respond(&live).unwrap();
            assert!(!reverse.cancellation().is_open());
            let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &live) else {
                panic!("one retry must answer the same live owner");
            };
            assert_eq!(reply.id, Some(RequestId::Number(700)));
            assert!(respond(&live).is_err());
            assert_memory_empty(&mut peer, &live);
        }

        #[test]
        fn stopped_automatic_reply_resumes_on_the_next_live_turn() {
            let live = Cx::for_testing();
            let caller = Cx::for_testing();
            let retry = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::with_protocol_era(
                SendAdmissionProbe::new(transport),
                ProtocolEra::Modern2026,
            );
            let mut sibling = executor.execute(&live, request(1)).unwrap();
            assert_request(take_queued(&mut peer, &live), request(1));
            let before = pending(&executor);
            executor.state.borrow_mut().transport.cancel_next = true;
            executor
                .drive_frame(&caller, admitted(&legacy_reverse_request(700)))
                .unwrap();
            assert!(caller.checkpoint().is_err());
            assert_eq!(executor.state.borrow().deferred_control_count(), 1);
            // Stop another caller at the actual retry boundary. Neither a
            // retry nor the fresh request may have reached the peer.
            executor.state.borrow_mut().transport.cancel_next = true;
            assert!(matches!(
                executor.execute(&retry, request(2)),
                Err(error) if error.code == McpErrorCode::RequestCancelled
            ));
            assert!(retry.checkpoint().is_err());
            assert_eq!(executor.state.borrow().deferred_control_count(), 1);
            assert_eq!(executor.state.borrow().next_generation, 1);
            assert_eq!(pending(&executor), before);
            assert_memory_empty(&mut peer, &live);
            executor.poll_timeouts_at(&live, Instant::now()).unwrap();
            assert_rejection(&mut peer, &live, 700);
            executor
                .drive_frame(&live, admitted(&JsonRpcMessage::Response(complete(1))))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut sibling).unwrap(),
                Some(complete(1))
            );
            assert_memory_empty(&mut peer, &live);
        }

        #[test]
        fn stopped_cancellation_send_keeps_the_exact_control_for_live_service() {
            let live = Cx::for_testing();
            let caller = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(
                SendAdmissionProbe::new(transport),
                ProtocolEra::Modern2026,
            );
            let mut first = executor.execute(&live, request(1)).unwrap();
            let mut sibling = executor.execute(&live, request(2)).unwrap();
            for id in [1, 2] {
                assert_request(take_queued(&mut peer, &live), request(id));
            }
            executor.state.borrow_mut().transport.cancel_next = true;
            executor.cancel(&caller, &mut first).unwrap();
            assert!(caller.checkpoint().is_err());
            assert!(executor.terminal_error().is_none());
            assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            assert_eq!(
                executor.try_take_response(&mut first).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            executor.poll_timeouts_at(&caller, Instant::now()).unwrap();
            assert_memory_empty(&mut peer, &live);
            peer.send(&live, &JsonRpcMessage::Response(complete(2)))
                .unwrap();
            assert_eq!(executor.wait(&live, &mut sibling).unwrap(), complete(2));
            assert_cancellation(&mut peer, &live, 1);
            assert_eq!(executor.take_cancellation_events().len(), 1);
            assert_memory_empty(&mut peer, &live);
        }

        #[test]
        fn live_caller_cannot_reclassify_unsent_control_without_cancellation() {
            for error in [
                TransportSendError::CancelledBeforeCommit,
                TransportSendError::BackpressureBeforeCommit(io::ErrorKind::BrokenPipe.into()),
            ] {
                let cx = Cx::for_testing();
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(2);
                let executor = RequestExecutor::with_protocol_era(
                    SendAdmissionProbe::new(transport),
                    ProtocolEra::Modern2026,
                );
                let _first = executor.execute(&cx, request(1)).unwrap();
                let _second = executor.execute(&cx, request(2)).unwrap();
                executor.state.borrow_mut().transport.false_refusal = Some(error);
                let incoming = admitted(&legacy_reverse_request(700));
                assert!(executor.drive_frame(&cx, incoming).is_err());
                assert!(cx.checkpoint().is_ok());
                assert_connection_failed(&executor);
                assert_eq!(executor.state.borrow().deferred_control_count(), 0);
                for id in [1, 2] {
                    assert_request(take_queued(&mut peer, &cx), request(id));
                }
                assert_memory_empty(&mut peer, &cx);
            }
        }

        #[test]
        fn rejection_queue_at_limit_services_recovered_capacity_before_overflow() {
            let cx = Cx::for_testing();
            let limit = i64::try_from(DEFAULT_MAX_IN_FLIGHT_EXECUTIONS).unwrap();
            for recovered in [true, false] {
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
                let executor = RequestExecutor::with_protocol_era(
                    SendAdmissionProbe::new(transport),
                    ProtocolEra::Modern2026,
                );
                let _owner = executor.execute(&cx, request(1)).unwrap();
                for id in 700..700 + limit {
                    executor
                        .drive_frame(&cx, admitted(&legacy_reverse_request(id)))
                        .unwrap();
                }
                assert_eq!(
                    executor.state.borrow().deferred_control_count(),
                    DEFAULT_MAX_IN_FLIGHT_EXECUTIONS
                );
                if recovered {
                    assert_request(take_queued(&mut peer, &cx), request(1));
                }
                let next = admitted(&legacy_reverse_request(700 + limit));
                let attempts = executor.state.borrow().transport.attempts;
                let result = executor.drive_frame(&cx, next);
                // Stop at the first refusal, including after one freed slot.
                assert_eq!(
                    executor.state.borrow().transport.attempts - attempts,
                    if recovered { 2 } else { 1 }
                );
                if recovered {
                    result.unwrap();
                    assert_rejection(&mut peer, &cx, 700);
                    assert_eq!(
                        executor.state.borrow().deferred_control_count(),
                        DEFAULT_MAX_IN_FLIGHT_EXECUTIONS
                    );
                    executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
                    assert_rejection(&mut peer, &cx, 701);
                    assert!(executor.terminal_error().is_none());
                } else {
                    assert!(result.is_err());
                    assert!(executor.terminal_error().is_some());
                    assert_eq!(executor.state.borrow().deferred_control_count(), 0);
                    assert_request(take_queued(&mut peer, &cx), request(1));
                }
                assert_memory_empty(&mut peer, &cx);
            }
        }

        #[test]
        fn deferred_memory_rejections_precede_new_requests_without_losing_ingress() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut first = executor.execute(&cx, request(1)).unwrap();
            for id in [700, 701] {
                executor
                    .drive_frame(&cx, admitted(&legacy_reverse_request(id)))
                    .unwrap();
            }
            assert_eq!(executor.state.borrow().deferred_rejections.len(), 2);
            assert!(executor.execute(&cx, request(2)).is_err());
            assert_eq!(executor.state.borrow().next_generation, 1);
            executor
                .drive_frame(&cx, admitted(&JsonRpcMessage::Response(complete(1))))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut first).unwrap(),
                Some(complete(1))
            );
            assert_request(take_queued(&mut peer, &cx), request(1));
            for id in [700, 701] {
                assert!(executor.execute(&cx, request(2)).is_err());
                let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &cx) else {
                    panic!("a deferred rejection must precede the next request");
                };
                assert_eq!(reply.id, Some(RequestId::Number(id)));
                assert_eq!(
                    reply.error.unwrap().code.as_i32(),
                    Some(i32::from(McpErrorCode::MethodNotFound))
                );
                assert!(executor.terminal_error().is_none());
                assert_eq!(executor.state.borrow().next_generation, 1);
            }
            assert!(executor.state.borrow().deferred_rejections.is_empty());
            let next = executor.execute(&cx, request(2)).unwrap();
            assert_eq!(next.generation(), 2);
            assert_request(take_queued(&mut peer, &cx), request(2));
            assert_memory_empty(&mut peer, &cx);
        }

        #[test]
        fn frame_driven_rejections_resume_when_the_peer_drains() {
            let cx = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut first = executor.execute(&cx, request(1)).unwrap();
            executor
                .drive_frame(&cx, admitted(&legacy_reverse_request(700)))
                .unwrap();
            assert_eq!(executor.state.borrow().deferred_rejections.len(), 1);
            assert_request(take_queued(&mut peer, &cx), request(1));
            executor
                .drive_frame(&cx, admitted(&JsonRpcMessage::Response(complete(1))))
                .unwrap();
            assert_eq!(
                executor.try_take_response(&mut first).unwrap(),
                Some(complete(1))
            );
            let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &cx) else {
                panic!("frame ingress must resume a backpressured reply");
            };
            assert_eq!(reply.id, Some(RequestId::Number(700)));
            assert!(reply.error.is_some());
            assert!(executor.state.borrow().deferred_rejections.is_empty());
            executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
            assert_memory_empty(&mut peer, &cx);
        }

        #[test]
        fn rejection_maintenance_cannot_spend_the_read_budget() {
            for quota in [1, 2] {
                let cx = Cx::for_testing();
                let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let mut first = executor.execute(&cx, request(1)).unwrap();
                peer.send(&cx, &legacy_reverse_request(700)).unwrap();
                executor.drive(&cx).unwrap();
                assert_request(take_queued(&mut peer, &cx), request(1));
                peer.send(&cx, &JsonRpcMessage::Response(complete(1)))
                    .unwrap();
                let caller =
                    Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(quota));
                let result = executor.drive(&caller);
                if quota == 1 {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                    assert!(executor.try_take_response(&mut first).unwrap().is_none());
                    assert!(executor.terminal_error().is_none());
                    executor.drive(&cx).unwrap();
                } else {
                    result.unwrap();
                }
                assert_eq!(
                    executor.try_take_response(&mut first).unwrap(),
                    Some(complete(1))
                );
                let JsonRpcMessage::Response(reply) = take_queued(&mut peer, &cx) else {
                    panic!("maintenance must commit exactly one error response");
                };
                assert_eq!(reply.id, Some(RequestId::Number(700)));
                assert!(reply.error.is_some());
                assert_memory_empty(&mut peer, &cx);
            }
        }

        fn memory_admission_preserves_siblings(as_notification: bool, era: ProtocolEra) {
            let live = Cx::for_testing();
            let stopped = Cx::for_testing();
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(8);
            let executor =
                RequestExecutor::with_protocol_era(SendAdmissionProbe::new(transport), era);
            let mut first = executor.execute(&live, request(1)).unwrap();
            let mut second = executor.execute(&live, request(2)).unwrap();
            for id in [1, 2] {
                assert_request(peer.recv(&live).unwrap(), request(id));
            }
            let before = pending(&executor);
            executor.state.borrow_mut().transport.cancel_next = true;
            assert_eq!(
                application_send(&executor, &stopped, as_notification)
                    .unwrap_err()
                    .code,
                McpErrorCode::RequestCancelled
            );
            assert!(stopped.checkpoint().is_err());
            assert!(live.checkpoint().is_ok());
            assert_uncommitted(&executor, &before);
            assert_eq!(executor.state.borrow().transport.attempts, 3);
            assert!(!executor.state.borrow().transport.inner.is_closed());
            assert_memory_empty(&mut peer, &live);

            // Receive in the opposite order to prove exact sibling ownership,
            // including the result parked while the other caller drives ingress.
            for id in [2, 1] {
                peer.send(&live, &JsonRpcMessage::Response(complete(id)))
                    .unwrap();
            }
            assert_eq!(executor.wait(&live, &mut first).unwrap(), complete(1));
            assert_eq!(executor.wait(&live, &mut second).unwrap(), complete(2));
            assert!(executor.take_uncorrelated_responses().is_empty());
            assert!(executor.take_cancellation_events().is_empty());

            // Reuse the refused request's id: no pending owner, tombstone,
            // cancellation control or generation may have been allocated.
            let mut next = executor.execute(&live, request(3)).unwrap();
            assert_eq!(next.generation(), 3);
            assert_request(peer.recv(&live).unwrap(), request(3));
            peer.send(&live, &JsonRpcMessage::Response(complete(3)))
                .unwrap();
            assert_eq!(executor.wait(&live, &mut next).unwrap(), complete(3));
            assert_memory_empty(&mut peer, &live);
        }

        #[test]
        fn cancelled_memory_notification_admission_preserves_siblings() {
            memory_admission_preserves_siblings(true, ProtocolEra::Modern2026);
        }

        #[test]
        fn cancelled_memory_request_admission_preserves_siblings() {
            for era in [ProtocolEra::Legacy2024, ProtocolEra::Modern2026] {
                memory_admission_preserves_siblings(false, era);
            }
        }

        #[derive(Default)]
        struct WriteObservation {
            bytes: Vec<u8>,
            partial_failure: Option<(usize, Cx)>,
            failed: bool,
            block_at: Option<usize>,
            block_flush: bool,
        }

        #[derive(Clone, Default)]
        struct ObservedWriter(Arc<Mutex<WriteObservation>>);

        impl Write for ObservedWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let mut observation = self.0.lock().unwrap();
                if observation.failed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if let Some(limit) = observation.block_at {
                    let count = limit
                        .saturating_sub(observation.bytes.len())
                        .min(bytes.len());
                    if count == 0 {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    observation.bytes.extend_from_slice(&bytes[..count]);
                    return Ok(count);
                }
                if let Some((prefix, cancel)) = observation.partial_failure.take() {
                    let written = prefix.min(bytes.len());
                    observation.bytes.extend_from_slice(&bytes[..written]);
                    observation.failed = true;
                    cancel.set_cancel_requested(true);
                    return Ok(written);
                }
                observation.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                let observation = self.0.lock().unwrap();
                if observation.block_flush {
                    Err(io::ErrorKind::WouldBlock.into())
                } else if observation.failed {
                    Err(io::ErrorKind::BrokenPipe.into())
                } else {
                    Ok(())
                }
            }
        }

        fn stdio_responses() -> Cursor<Vec<u8>> {
            let mut bytes = Vec::new();
            for id in [2, 1, 3] {
                bytes.extend(serde_json::to_vec(&complete(id)).unwrap());
                bytes.push(b'\n');
            }
            Cursor::new(bytes)
        }

        #[test]
        fn partial_stdio_cancellation_is_terminal_and_never_retried() {
            let cx = Cx::for_testing();
            let writer = ObservedWriter::default();
            let transport = StdioTransport::new(stdio_responses(), writer.clone());
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut first = executor.execute(&cx, request(1)).unwrap();
            let mut live = executor.execute(&cx, request(2)).unwrap();
            let limit = writer.0.lock().unwrap().bytes.len() + 7;
            writer.0.lock().unwrap().block_at = Some(limit);
            assert!(executor.cancel(&cx, &mut first).is_err());
            assert!(executor.terminal_error().is_some());
            assert!(executor.state.borrow().transport.is_closed());
            assert!(executor.state.borrow().deferred_cancellations.is_empty());
            assert_eq!(
                executor.try_take_response(&mut first).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            assert_ne!(
                executor.try_take_response(&mut live).unwrap_err().code,
                McpErrorCode::RequestCancelled
            );
            writer.0.lock().unwrap().block_at = None;
            executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
            assert_eq!(writer.0.lock().unwrap().bytes.len(), limit);
            assert_eq!(executor.take_cancellation_events().len(), 1);
        }

        #[test]
        fn would_block_after_partial_stdio_write_or_flush_retires_every_waiter() {
            for as_notification in [false, true] {
                let message = if as_notification {
                    notification()
                } else {
                    request(3)
                };
                let encoded = fastmcp_transport::Codec::new()
                    .encode_ndjson_request(&message)
                    .unwrap();
                for accepted in [0, 7, encoded.len()] {
                    let cx = Cx::for_testing();
                    let writer = ObservedWriter::default();
                    let transport = StdioTransport::new(stdio_responses(), writer.clone());
                    let executor =
                        RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                    let mut first = executor.execute(&cx, request(1)).unwrap();
                    let mut second = executor.execute(&cx, request(2)).unwrap();
                    let mut expected = writer.0.lock().unwrap().bytes.clone();
                    if accepted == encoded.len() {
                        writer.0.lock().unwrap().block_flush = true;
                    } else {
                        writer.0.lock().unwrap().block_at = Some(expected.len() + accepted);
                    }
                    expected.extend_from_slice(&encoded[..accepted]);
                    assert!(application_send(&executor, &cx, as_notification).is_err());
                    assert_eq!(writer.0.lock().unwrap().bytes, expected);
                    assert!(executor.state.borrow().transport.is_closed());
                    assert_connection_failed(&executor);
                    assert!(executor.try_take_response(&mut first).is_err());
                    assert!(executor.try_take_response(&mut second).is_err());
                    assert!(application_send(&executor, &cx, as_notification).is_err());
                    assert_eq!(writer.0.lock().unwrap().bytes, expected);
                }
            }
        }

        #[test]
        fn uncertain_reverse_writes_retire_waiters_and_reverse_owners() {
            for era in [ProtocolEra::Legacy2024, ProtocolEra::Modern2026] {
                let cx = Cx::for_testing();
                let writer = ObservedWriter::default();
                let transport = StdioTransport::new(stdio_responses(), writer.clone());
                let executor = RequestExecutor::with_protocol_era(transport, era);
                let _first = executor.execute(&cx, request(1)).unwrap();
                let _second = executor.execute(&cx, request(2)).unwrap();
                let original = writer.0.lock().unwrap().bytes.len();
                writer.0.lock().unwrap().block_at = Some(original + 7);
                let incoming = admitted(&legacy_reverse_request(700));
                if era == ProtocolEra::Legacy2024 {
                    executor.drive_frame(&cx, incoming).unwrap();
                    let reverse = executor.take_reverse_requests().pop().unwrap();
                    assert!(
                        executor
                            .respond_to_reverse_request(&cx, &reverse, Value::Null)
                            .is_err()
                    );
                    assert!(reverse.cancellation().is_cancel_requested());
                } else {
                    assert!(executor.drive_frame(&cx, incoming).is_err());
                }
                assert_eq!(writer.0.lock().unwrap().bytes.len(), original + 7);
                assert_connection_failed(&executor);
                assert!(executor.state.borrow().pending_reverse_requests.is_empty());
                assert!(executor.state.borrow().deferred_rejections.is_empty());
            }
        }

        #[test]
        fn cancelled_stdio_reservation_preserves_siblings_and_later_writes() {
            for as_notification in [false, true] {
                let live = Cx::for_testing();
                let stopped = Cx::for_testing();
                let writer = ObservedWriter::default();
                let transport = StdioTransport::new(stdio_responses(), writer.clone());
                let executor = RequestExecutor::with_protocol_era(
                    SendAdmissionProbe::new(transport),
                    ProtocolEra::Modern2026,
                );
                let mut first = executor.execute(&live, request(1)).unwrap();
                let mut second = executor.execute(&live, request(2)).unwrap();
                let before = pending(&executor);
                let original_bytes = writer.0.lock().unwrap().bytes.clone();
                executor.state.borrow_mut().transport.cancel_next = true;
                assert_eq!(
                    application_send(&executor, &stopped, as_notification)
                        .unwrap_err()
                        .code,
                    McpErrorCode::RequestCancelled
                );
                assert!(stopped.checkpoint().is_err());
                assert_uncommitted(&executor, &before);
                assert_eq!(writer.0.lock().unwrap().bytes, original_bytes);
                assert!(!executor.state.borrow().transport.inner.is_closed());
                assert_eq!(executor.wait(&live, &mut first).unwrap(), complete(1));
                assert_eq!(executor.wait(&live, &mut second).unwrap(), complete(2));

                let mut next = executor.execute(&live, request(3)).unwrap();
                assert_eq!(next.generation(), 3);
                assert_eq!(executor.wait(&live, &mut next).unwrap(), complete(3));
                executor.send_notification(&live, notification()).unwrap();
                let bytes = writer.0.lock().unwrap().bytes.clone();
                let written = bytes
                    .split(|byte| *byte == b'\n')
                    .filter(|line| !line.is_empty())
                    .map(|line| serde_json::from_slice::<JsonRpcMessage>(line).unwrap())
                    .collect::<Vec<_>>();
                let expected = [request(1), request(2), request(3), notification()];
                assert_eq!(written.len(), expected.len());
                for (actual, expected) in written.into_iter().zip(expected) {
                    assert_request(actual, expected);
                }
                assert!(executor.take_cancellation_events().is_empty());
                assert!(executor.take_uncorrelated_responses().is_empty());
            }
        }

        /// Deliberately implements only the original trait entrypoint. Its
        /// Cancelled error has no publication proof, even if Cx is stopped.
        struct UnclassifiedCancellation {
            inner: MemoryTransport,
            next_failure: Option<(bool, bool)>,
        }

        impl Transport for UnclassifiedCancellation {
            fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                let Some((publish, stop)) = self.next_failure.take() else {
                    return self.inner.send(cx, message);
                };
                if publish {
                    self.inner.send(cx, message)?;
                }
                if stop {
                    cx.set_cancel_requested(true);
                }
                Err(TransportError::Cancelled)
            }

            fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                self.inner.recv(cx)
            }

            fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
                self.inner.close(cx)
            }
        }

        #[test]
        fn unclassified_would_block_cannot_authorize_a_retry() {
            // Identical full queue, but this send-only wrapper provides no
            // publication guarantee. The executor must use the default policy.
            let cx = Cx::for_testing();
            let (inner, mut peer) = create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(
                UnclassifiedCancellation {
                    inner,
                    next_failure: None,
                },
                ProtocolEra::Modern2026,
            );
            let _first = executor.execute(&cx, request(1)).unwrap();
            let _second = executor.execute(&cx, request(2)).unwrap();
            assert!(executor.execute(&cx, request(3)).is_err());
            assert_connection_failed(&executor);
            for id in [1, 2] {
                assert_request(take_queued(&mut peer, &cx), request(id));
            }
            assert!(executor.execute(&cx, request(3)).is_err());
            assert_memory_empty(&mut peer, &cx);
        }

        #[test]
        fn uncertain_cancelled_send_stays_fatal_before_and_after_publication() {
            for as_notification in [false, true] {
                for (publish, stop) in [(false, false), (false, true), (true, true)] {
                    let live = Cx::for_testing();
                    let caller = Cx::for_testing();
                    let (inner, mut peer) = create_memory_transport_pair_with_capacity(8);
                    let executor = RequestExecutor::with_protocol_era(
                        UnclassifiedCancellation {
                            inner,
                            next_failure: None,
                        },
                        ProtocolEra::Modern2026,
                    );
                    let mut first = executor.execute(&live, request(1)).unwrap();
                    let mut second = executor.execute(&live, request(2)).unwrap();
                    executor.state.borrow_mut().transport.next_failure = Some((publish, stop));
                    assert_eq!(
                        application_send(&executor, &caller, as_notification)
                            .unwrap_err()
                            .code,
                        McpErrorCode::RequestCancelled
                    );
                    assert_eq!(caller.checkpoint().is_err(), stop);
                    assert!(live.checkpoint().is_ok());
                    assert_connection_failed(&executor);
                    assert!(executor.try_take_response(&mut first).is_err());
                    assert!(executor.try_take_response(&mut second).is_err());
                    assert!(application_send(&executor, &live, as_notification).is_err());
                    for id in [1, 2] {
                        assert_request(peer.recv(&live).unwrap(), request(id));
                    }
                    if publish {
                        assert_request(
                            peer.recv(&live).unwrap(),
                            if as_notification {
                                notification()
                            } else {
                                request(3)
                            },
                        );
                    }
                    assert_memory_empty(&mut peer, &live);
                }
            }
        }

        #[test]
        fn cancelled_caller_does_not_hide_a_closed_memory_sender() {
            for as_notification in [false, true] {
                let live = Cx::for_testing();
                let stopped = Cx::for_testing();
                let (transport, _peer) = create_memory_transport_pair_with_capacity(8);
                let executor = RequestExecutor::with_protocol_era(
                    SendAdmissionProbe::new(transport),
                    ProtocolEra::Modern2026,
                );
                let mut first = executor.execute(&live, request(1)).unwrap();
                let mut second = executor.execute(&live, request(2)).unwrap();
                {
                    let mut state = executor.state.borrow_mut();
                    state.transport.inner.close(&live).unwrap();
                    state.transport.cancel_next = true;
                }
                assert_ne!(
                    application_send(&executor, &stopped, as_notification)
                        .unwrap_err()
                        .code,
                    McpErrorCode::RequestCancelled
                );
                assert!(stopped.checkpoint().is_err());
                assert_connection_failed(&executor);
                assert!(executor.try_take_response(&mut first).is_err());
                assert!(executor.try_take_response(&mut second).is_err());
            }
        }

        #[test]
        fn cancellation_during_partial_stdio_commit_remains_connection_fatal() {
            for as_notification in [false, true] {
                let live = Cx::for_testing();
                let stopped = Cx::for_testing();
                let writer = ObservedWriter::default();
                let transport = StdioTransport::new(stdio_responses(), writer.clone());
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let mut first = executor.execute(&live, request(1)).unwrap();
                let mut second = executor.execute(&live, request(2)).unwrap();
                let original = writer.0.lock().unwrap().bytes.clone();
                writer.0.lock().unwrap().partial_failure = Some((7, stopped.clone()));
                assert_ne!(
                    application_send(&executor, &stopped, as_notification)
                        .unwrap_err()
                        .code,
                    McpErrorCode::RequestCancelled
                );
                assert!(stopped.checkpoint().is_err());
                assert!(executor.state.borrow().transport.is_closed());
                let bytes = writer.0.lock().unwrap().bytes.clone();
                assert_eq!(bytes.len(), original.len() + 7);
                assert_eq!(&bytes[..original.len()], original.as_slice());
                assert_connection_failed(&executor);
                assert!(executor.try_take_response(&mut first).is_err());
                assert!(executor.try_take_response(&mut second).is_err());
                assert!(application_send(&executor, &live, as_notification).is_err());
                assert_eq!(writer.0.lock().unwrap().bytes, bytes);
            }
        }

        #[test]
        fn uncommitted_send_receipt_requires_a_stopped_underlying_caller() {
            for as_notification in [false, true] {
                let live = Cx::for_testing();
                let executor = RequestExecutor::with_protocol_era(
                    ScriptedTransport::new([]),
                    ProtocolEra::Modern2026,
                );
                let mut first = executor.execute(&live, request(1)).unwrap();
                let mut second = executor.execute(&live, request(2)).unwrap();
                // An inconsistent adapter receipt alone cannot authorize the
                // local-cancellation branch while the actual caller is live.
                let result = if as_notification {
                    executor
                        .send_notification_with_commit(
                            &live,
                            None,
                            notification(),
                            false,
                            |_, _, _| Err(TransportSendError::CancelledBeforeCommit),
                        )
                        .map(drop)
                } else {
                    executor
                        .execute_with_commit(
                            &live,
                            request(3),
                            ExecutionTimeoutPolicy::Request(RequestTimeoutPolicy::default()),
                            None,
                            None,
                            |_, _, _| Err(TransportSendError::CancelledBeforeCommit),
                        )
                        .map(drop)
                };
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                assert!(live.checkpoint().is_ok());
                assert_connection_failed(&executor);
                assert!(executor.try_take_response(&mut first).is_err());
                assert!(executor.try_take_response(&mut second).is_err());
                assert_eq!(executor.state.borrow().transport.sent.len(), 2);
            }
        }

        #[test]
        fn external_commit_cancellation_after_publication_remains_fatal() {
            for as_notification in [false, true] {
                let live = Cx::for_testing();
                let caller = Cx::for_testing();
                let cancellation = McpRequestCancellation::new();
                let (mut sender, mut peer) = create_memory_transport_pair_with_capacity(8);
                let executor = external_executor();
                let mut first = executor
                    .execute_external(
                        &live,
                        &cancellation,
                        request(1),
                        RequestTimeoutPolicy::default(),
                        |message| sender.send(&live, message),
                    )
                    .unwrap()
                    .break_value()
                    .unwrap();
                let mut second = executor
                    .execute_external(
                        &live,
                        &cancellation,
                        request(2),
                        RequestTimeoutPolicy::default(),
                        |message| sender.send(&live, message),
                    )
                    .unwrap()
                    .break_value()
                    .unwrap();
                let commit = |message: &JsonRpcMessage| {
                    sender.send(&caller, message)?;
                    caller.set_cancel_requested(true);
                    Err(TransportError::Cancelled)
                };
                let result = if as_notification {
                    executor
                        .send_external_notification(&caller, &cancellation, notification(), commit)
                        .map(drop)
                } else {
                    executor
                        .execute_external(
                            &caller,
                            &cancellation,
                            request(3),
                            RequestTimeoutPolicy::default(),
                            commit,
                        )
                        .map(drop)
                };
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                assert!(caller.checkpoint().is_err());
                assert!(live.checkpoint().is_ok());
                assert_connection_failed(&executor);
                assert!(executor.try_take_response(&mut first).is_err());
                assert!(executor.try_take_response(&mut second).is_err());
                for id in [1, 2] {
                    assert_request(peer.recv(&live).unwrap(), request(id));
                }
                assert_request(
                    peer.recv(&live).unwrap(),
                    if as_notification {
                        notification()
                    } else {
                        request(3)
                    },
                );
                let replayed = Cell::new(false);
                assert!(
                    executor
                        .send_external_notification(&live, &cancellation, notification(), |_| {
                            replayed.set(true);
                            Ok(())
                        })
                        .is_err()
                );
                assert!(!replayed.get());
                assert_memory_empty(&mut peer, &live);
            }
        }
    }

    mod receive_interruption {
        use super::send_admission::{
            assert_cancellation, assert_memory_empty, assert_request, take_queued,
        };
        use super::*;
        use fastmcp_transport::{
            ClientTransportRecvHalf, MemoryRecvHalf, MemorySendHalf, TransportRecvHalf,
            TransportSendHalf,
        };

        /// The hook runs only after the executor admits a transport read.
        /// Framing, cancellation admission and queue ownership still belong
        /// to the real memory halves, with no timing-dependent worker sleeps.
        #[derive(Debug)]
        struct MemoryReceiveProbe {
            receiver: MemoryRecvHalf,
            sender: MemorySendHalf,
            cancel_on_receive: Option<Cx>,
            drop_on_receive: Option<RequestExecution<Self>>,
            receive_attempts: usize,
        }

        impl MemoryReceiveProbe {
            fn begin_receive(&mut self, cx: &Cx) {
                self.receive_attempts += 1;
                drop(self.drop_on_receive.take());
                if let Some(cancel) = self.cancel_on_receive.take() {
                    assert!(
                        cx.checkpoint().is_ok(),
                        "the read must start with a live caller"
                    );
                    cancel.set_cancel_requested(true);
                }
            }

            fn receive_frame(&mut self, cx: &Cx) -> Result<ReceivedTransportFrame, TransportError> {
                self.begin_receive(cx);
                self.receiver.recv_with_source(cx)
            }
        }

        impl Transport for MemoryReceiveProbe {
            fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                self.sender.send(cx, message)
            }

            fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                self.begin_receive(cx);
                self.receiver.recv(cx)
            }

            fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
                self.receiver.close(cx)?;
                self.sender.close(cx)
            }
        }

        fn memory_executor(
            cx: &Cx,
            era: ResultPeerEra,
            retain_source: bool,
        ) -> (
            RequestExecutor<MemoryReceiveProbe>,
            fastmcp_transport::memory::MemoryTransport,
        ) {
            let (transport, peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
            let (receiver, sender) = transport.into_split();
            let executor = RequestExecutor::with_source_frame_receiver(
                MemoryReceiveProbe {
                    receiver,
                    sender,
                    cancel_on_receive: Some(cx.clone()),
                    drop_on_receive: None,
                    receive_attempts: 0,
                },
                era,
                retain_source.then_some(MemoryReceiveProbe::receive_frame),
            );
            (executor, peer)
        }

        fn complete(id: i64, text: &str) -> JsonRpcMessage {
            response(
                id,
                serde_json::json!({
                    "resultType": "complete",
                    "content": [{"type": "text", "text": text}],
                    "isError": false,
                }),
            )
        }

        #[test]
        fn completed_drop_during_receive_releases_bytes_before_sibling_progress() {
            for retain_source in [false, true] {
                for abandon in [false, true] {
                    let cx = Cx::for_testing();
                    let (executor, mut peer) =
                        memory_executor(&cx, ResultPeerEra::Modern, retain_source);
                    executor.state.borrow_mut().transport.cancel_on_receive = None;
                    let mut first = Some(executor.execute(&cx, request(41)).unwrap());
                    let mut sibling = executor.execute(&cx, request(42)).unwrap();
                    for id in [41, 42] {
                        assert_request(take_queued(&mut peer, &cx), request(id));
                    }
                    peer.send(&cx, &sized_progress(41, 1, 256)).unwrap();
                    peer.send(&cx, &complete(41, "first")).unwrap();
                    executor.drive(&cx).unwrap();
                    executor.drive(&cx).unwrap();
                    {
                        let mut state = executor.state.borrow_mut();
                        assert_eq!(state.stream_notifications.bytes, 256);
                        assert_eq!(state.completed.len(), 1);
                        if abandon {
                            state.transport.drop_on_receive = first.take();
                        }
                    }
                    peer.send(&cx, &sized_progress(42, 1, 512)).unwrap();
                    executor.drive(&cx).unwrap();
                    // Observe the exact turn before another call can run maintenance.
                    {
                        let state = executor.state.borrow();
                        let expected = if abandon { 512 } else { 768 };
                        assert_eq!(state.stream_notifications.bytes, expected);
                        assert_eq!(state.completed.len(), usize::from(!abandon));
                    }
                    if let Some(mut first) = first {
                        let (reply, events) = executor.wait_with_stream(&cx, &mut first).unwrap();
                        assert_eq!(reply.id, Some(RequestId::Number(41)));
                        assert_eq!(events.len(), 1);
                    }
                    peer.send(&cx, &complete(42, "sibling")).unwrap();
                    let (reply, events) = executor.wait_with_stream(&cx, &mut sibling).unwrap();
                    assert_eq!(reply.id, Some(RequestId::Number(42)));
                    assert_eq!(events.len(), 1);
                    assert_eq!(events[0].params.as_ref().unwrap()["progressToken"], 42);
                    assert_eq!(executor.state.borrow().stream_notifications.bytes, 0);
                    assert!(executor.take_cancellation_events().is_empty());
                    assert_memory_empty(&mut peer, &cx);
                }
            }
        }

        #[test]
        fn owner_dropped_during_receive_cannot_retain_a_late_final() {
            for retain_source in [false, true] {
                for abandon in [false, true] {
                    let cx = Cx::for_testing();
                    let (executor, mut peer) =
                        memory_executor(&cx, ResultPeerEra::Modern, retain_source);
                    let mut first = Some(executor.execute(&cx, request(41)).unwrap());
                    let mut sibling = executor.execute(&cx, request(42)).unwrap();
                    for id in [41, 42] {
                        assert_request(take_queued(&mut peer, &cx), request(id));
                    }
                    let final_frame = complete(41, "first");
                    peer.send(&cx, &final_frame).unwrap();
                    peer.send(&cx, &complete(42, "sibling")).unwrap();
                    {
                        let mut state = executor.state.borrow_mut();
                        state.transport.cancel_on_receive = None;
                        if abandon {
                            state.transport.drop_on_receive = first.take();
                        }
                    }
                    executor.drive(&cx).unwrap();
                    assert_eq!(executor.state.borrow().transport.receive_attempts, 1);
                    assert!(executor.take_uncorrelated_responses().is_empty());
                    let events = executor.take_cancellation_events();
                    if let Some(mut first) = first {
                        let JsonRpcMessage::Response(expected) = final_frame else {
                            unreachable!();
                        };
                        let actual = executor.try_take_response(&mut first).unwrap();
                        assert_eq!(actual, Some(expected));
                        assert!(events.is_empty());
                    } else {
                        assert_eq!(
                            events,
                            vec![CancellationRequested {
                                request_id: RequestId::Number(41),
                                reason: ExecutionTerminalReason::CallerDropped,
                            }]
                        );
                        assert_cancellation(&mut peer, &cx, 41);
                    }
                    assert!(executor.terminal_records().is_empty());
                    assert!(executor.state.borrow().completed.is_empty());
                    let JsonRpcMessage::Response(expected) = complete(42, "sibling") else {
                        unreachable!();
                    };
                    assert_eq!(executor.wait(&cx, &mut sibling).unwrap(), expected);
                    assert!(executor.terminal_error().is_none());
                    assert_memory_empty(&mut peer, &cx);
                }
            }
        }

        #[test]
        fn owner_dropped_during_receive_does_not_survive_a_disconnect() {
            for retain_source in [false, true] {
                let cx = Cx::for_testing();
                let (executor, mut peer) =
                    memory_executor(&cx, ResultPeerEra::Modern, retain_source);
                let first = executor.execute(&cx, request(41)).unwrap();
                let mut sibling = executor.execute(&cx, request(42)).unwrap();
                for id in [41, 42] {
                    assert_request(take_queued(&mut peer, &cx), request(id));
                }
                peer.close(&cx).unwrap();
                {
                    let mut state = executor.state.borrow_mut();
                    state.transport.cancel_on_receive = None;
                    state.transport.drop_on_receive = Some(first);
                }
                let loss = executor.drive(&cx).unwrap_err();
                assert_eq!(
                    executor.take_cancellation_events(),
                    vec![CancellationRequested {
                        request_id: RequestId::Number(41),
                        reason: ExecutionTerminalReason::CallerDropped,
                    }]
                );
                assert_eq!(
                    sibling.terminal_reason(),
                    Some(ExecutionTerminalReason::ConnectionLost)
                );
                let error = executor.try_take_response(&mut sibling).unwrap_err();
                assert_eq!(error.message, loss.message);
                assert!(executor.terminal_records().is_empty());
                let state = executor.state.borrow();
                assert_eq!(state.transport.receive_attempts, 1);
                assert!(state.completed.is_empty());
                assert_eq!(state.deferred_control_count(), 0);
            }
        }

        #[test]
        fn terminal_fanout_releases_unobserved_drops_without_writing() {
            for stop in [false, true] {
                for contended in [false, true] {
                    let cx = Cx::for_testing();
                    let (transport, mut peer) =
                        fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
                    let executor = RequestExecutor::new(transport);
                    let first = executor.execute(&cx, request(41)).unwrap();
                    let mut sibling = executor.execute(&cx, request(42)).unwrap();
                    for id in [41, 42] {
                        assert_request(take_queued(&mut peer, &cx), request(id));
                    }
                    let guard = contended.then(|| executor.state.borrow_mut());
                    drop(first);
                    drop(guard);
                    let error = McpError::internal_error("first disconnect");
                    if stop {
                        executor.stop_connection(error.clone());
                    } else {
                        executor.fail_connection(error.clone());
                    }
                    executor.fail_connection(McpError::internal_error("second disconnect"));
                    assert_eq!(
                        executor.take_cancellation_events(),
                        vec![CancellationRequested {
                            request_id: RequestId::Number(41),
                            reason: ExecutionTerminalReason::CallerDropped,
                        }]
                    );
                    let failure = executor.try_take_response(&mut sibling).unwrap_err();
                    assert_eq!(failure.message, error.message);
                    assert!(executor.terminal_records().is_empty());
                    assert_memory_empty(&mut peer, &cx);
                    let state = executor.state.borrow();
                    assert!(state.completed.is_empty());
                    assert!(state.terminal_retention.is_empty());
                    assert!(state.tombstones.is_empty());
                    assert_eq!(state.deferred_control_count(), 0);
                }
            }
        }

        #[test]
        fn cancelled_active_memory_receive_preserves_sibling_requests() {
            for era in [ResultPeerEra::Legacy, ResultPeerEra::Modern] {
                for retain_source in [false, true] {
                    for origin_is_waiter in [false, true] {
                        let live = Cx::for_testing();
                        let stopped = Cx::for_testing();
                        let origin = if origin_is_waiter { &stopped } else { &live };
                        let (executor, mut peer) = memory_executor(&stopped, era, retain_source);
                        let mut cancelled = executor.execute(origin, request(41)).unwrap();
                        let mut sibling = executor.execute(&live, request(42)).unwrap();
                        for expected in [41, 42] {
                            let JsonRpcMessage::Request(received) = peer.recv(&live).unwrap()
                            else {
                                panic!("the application request must reach the real peer");
                            };
                            assert_eq!(received.id, Some(RequestId::Number(expected)));
                        }
                        // This complete frame is already queued when receive
                        // is interrupted. A later live read must consume and
                        // discard it under the cancelled owner's tombstone.
                        peer.send(&live, &complete(41, "late cancelled result"))
                            .unwrap();
                        assert_eq!(
                            executor.wait(&stopped, &mut cancelled).unwrap_err().code,
                            McpErrorCode::RequestCancelled
                        );
                        assert_eq!(executor.state.borrow().transport.receive_attempts, 1);
                        assert_eq!(executor.pending_records().len(), 1);
                        assert_eq!(
                            executor.pending_records()[0].request_id,
                            RequestId::Number(42)
                        );
                        assert!(executor.terminal_error().is_none());
                        assert!(!executor.state.borrow().transport.receiver.is_closed());
                        assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);

                        let JsonRpcMessage::Response(expected) = complete(42, "sibling result")
                        else {
                            unreachable!();
                        };
                        peer.send(&live, &JsonRpcMessage::Response(expected.clone()))
                            .unwrap();
                        let (actual, source) =
                            executor.wait_with_raw_result(&live, &mut sibling).unwrap();
                        assert_eq!(actual, expected);
                        assert_eq!(
                            source,
                            retain_source.then(|| {
                                serde_json::to_string(expected.result.as_ref().unwrap()).unwrap()
                            })
                        );
                        assert_eq!(executor.state.borrow().transport.receive_attempts, 3);
                        assert!(executor.take_uncorrelated_responses().is_empty());
                        assert!(executor.state.borrow().deferred_cancellations.is_empty());
                        let JsonRpcMessage::Request(control) = peer.recv(&live).unwrap() else {
                            panic!("a live service turn must deliver the deferred cancellation");
                        };
                        assert!(control.is_notification());
                        assert_eq!(control.method, "notifications/cancelled");
                        assert_eq!(control.params.as_ref().unwrap()["requestId"], 41);

                        let mut next = executor.execute(&live, request(43)).unwrap();
                        let JsonRpcMessage::Request(application) = peer.recv(&live).unwrap() else {
                            panic!("the connection must admit new work after local cancellation");
                        };
                        assert_eq!(application.id, Some(RequestId::Number(43)));
                        let JsonRpcMessage::Response(expected) = complete(43, "next result") else {
                            unreachable!();
                        };
                        peer.send(&live, &JsonRpcMessage::Response(expected.clone()))
                            .unwrap();
                        assert_eq!(executor.wait(&live, &mut next).unwrap(), expected);
                        assert_eq!(executor.take_cancellation_events().len(), 1);
                        assert!(executor.pending_records().is_empty());
                        assert!(executor.terminal_error().is_none());
                        assert!(stopped.checkpoint().is_err());
                        assert!(live.checkpoint().is_ok());
                    }
                }
            }
        }

        #[test]
        fn cancelled_connection_service_receive_preserves_live_owners() {
            for retain_source in [false, true] {
                let live = Cx::for_testing();
                let stopped = Cx::for_testing();
                let (executor, mut peer) =
                    memory_executor(&stopped, ResultPeerEra::Modern, retain_source);
                let mut first = executor.execute(&live, request(51)).unwrap();
                let mut second = executor.execute(&live, request(52)).unwrap();
                assert_eq!(
                    executor.drive(&stopped).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(executor.state.borrow().transport.receive_attempts, 1);
                assert_eq!(executor.pending_records().len(), 2);
                assert!(executor.terminal_error().is_none());
                assert!(executor.take_cancellation_events().is_empty());
                assert!(executor.state.borrow().deferred_cancellations.is_empty());

                for id in [52, 51] {
                    peer.send(&live, &complete(id, "live owner")).unwrap();
                }
                assert_eq!(
                    executor.wait(&live, &mut first).unwrap().id,
                    Some(RequestId::Number(51))
                );
                assert_eq!(
                    executor.wait(&live, &mut second).unwrap().id,
                    Some(RequestId::Number(52))
                );
                assert!(executor.terminal_error().is_none());
                assert!(executor.take_cancellation_events().is_empty());
            }
        }

        #[test]
        fn closed_memory_receive_still_fails_siblings_when_waiter_is_cancelled() {
            for retain_source in [false, true] {
                let live = Cx::for_testing();
                let stopped = Cx::for_testing();
                let (executor, _peer) =
                    memory_executor(&stopped, ResultPeerEra::Modern, retain_source);
                let mut cancelled = executor.execute(&stopped, request(61)).unwrap();
                let mut sibling = executor.execute(&live, request(62)).unwrap();
                executor
                    .state
                    .borrow_mut()
                    .transport
                    .receiver
                    .close(&live)
                    .unwrap();
                assert_eq!(
                    executor.wait(&stopped, &mut cancelled).unwrap_err().code,
                    McpErrorCode::RequestCancelled
                );
                assert_eq!(executor.state.borrow().transport.receive_attempts, 1);
                assert!(executor.terminal_error().is_some());
                assert_eq!(
                    executor.terminal_records()[0].terminal_reason,
                    ExecutionTerminalReason::ConnectionLost
                );
                assert!(executor.wait(&live, &mut sibling).is_err());
                assert!(executor.pending_records().is_empty());
                assert!(executor.state.borrow().deferred_cancellations.is_empty());
                assert!(executor.execute(&live, request(63)).is_err());
            }
        }

        #[test]
        fn unattributed_receive_errors_remain_connection_failures() {
            for retain_source in [false, true] {
                for failure in [
                    TransportError::Cancelled,
                    TransportError::Io(std::io::ErrorKind::ConnectionReset.into()),
                ] {
                    let transport = if retain_source {
                        ScriptedTransport::with_source_frames([Err(failure)])
                    } else {
                        ScriptedTransport::new([Err(failure)])
                    };
                    let executor = RequestExecutor::with_source_frame_receiver(
                        transport,
                        ResultPeerEra::Modern,
                        retain_source.then_some(receive_scripted_source_frame),
                    );
                    let live = Cx::for_testing();
                    let mut first = executor.execute(&live, request(71)).unwrap();
                    let mut sibling = executor.execute(&live, request(72)).unwrap();
                    assert!(executor.wait(&live, &mut first).is_err());
                    assert!(live.checkpoint().is_ok());
                    assert!(executor.terminal_error().is_some());
                    assert_eq!(
                        executor.terminal_records()[0].terminal_reason,
                        ExecutionTerminalReason::ConnectionLost
                    );
                    assert!(executor.wait(&live, &mut sibling).is_err());
                    assert!(executor.pending_records().is_empty());
                    assert!(executor.execute(&live, request(73)).is_err());
                }
            }
        }
    }

    #[test]
    fn request_execution_rejects_edited_envelopes_before_servicing_siblings() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([]));
        drop(executor.execute(&cx, request(41)).unwrap());
        let mut version = request(42);
        version.jsonrpc = "1.0".into();
        let mut fractional = request(42);
        fractional.id = Some(RequestId::Integer("42.5".to_owned()));
        for invalid in [version, fractional] {
            assert!(matches!(
                executor.execute(&cx, invalid),
                Err(error) if error.code == McpErrorCode::InvalidParams
            ));
            let state = executor.state.borrow();
            assert_eq!(state.transport.io_calls, [1, 0, 0]);
            assert_eq!(state.deferred_cancellations.len(), 1);
            assert_eq!(state.next_generation, 1);
            assert!(state.pending.is_empty());
            assert!(state.terminal_error.get().is_none());
        }
        let corrected = executor.execute(&cx, request(42)).unwrap();
        let state = executor.state.borrow();
        assert_eq!(state.transport.sent.len(), 3);
        let JsonRpcMessage::Request(control) = &state.transport.sent[1] else {
            panic!("the deferred cancellation must precede the corrected request");
        };
        assert_eq!(control.method, "notifications/cancelled");
        assert_eq!(control.params.as_ref().unwrap()["requestId"], 41);
        let JsonRpcMessage::Request(published) = &state.transport.sent[2] else {
            panic!("expected corrected application request");
        };
        assert_eq!(published.id.as_ref(), Some(corrected.request_id()));
    }

    #[test]
    fn precommit_refusal_preserves_registration_after_deferred_controls() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([]));
        drop(executor.execute(&cx, request(41)).unwrap());
        let result = executor.execute_with_deadline_policy(
            &cx,
            request(42),
            ExecutionTimeoutPolicy::Request(RequestTimeoutPolicy::default()),
            None,
            None,
            Some(&|| Err(McpError::invalid_request("snapshot expired during service"))),
        );
        assert!(matches!(
            result,
            Err(error) if error.code == McpErrorCode::InvalidRequest
                && error.message == "snapshot expired during service"
        ));
        {
            let state = executor.state.borrow();
            assert!(state.deferred_cancellations.is_empty());
            assert_eq!(state.transport.io_calls, [2, 0, 0]);
            let JsonRpcMessage::Request(control) = &state.transport.sent[1] else {
                panic!("only the old cancellation should have been sent");
            };
            assert_eq!(control.method, "notifications/cancelled");
            assert_eq!(state.next_generation, 1);
            assert!(state.pending.is_empty());
            assert!(state.terminal_error.get().is_none());
        }
        let corrected = executor.execute(&cx, request(42)).unwrap();
        assert_eq!(corrected.request_id(), &RequestId::Number(42));
        assert_eq!(executor.state.borrow().next_generation, 2);
    }

    #[test]
    fn deferred_control_maintenance_exhaustion_preserves_sibling_ownership() {
        for driver in ["execute", "drive", "wait"] {
            let connection_cx = Cx::for_testing();
            let executor = RequestExecutor::new(ScriptedTransport::new([Ok(response(
                42,
                serde_json::json!({"sibling": true}),
            ))]));
            let dropped = executor.execute(&connection_cx, request(41)).unwrap();
            let mut sibling = executor.execute(&connection_cx, request(42)).unwrap();
            let mut waiting =
                (driver == "wait").then(|| executor.execute(&connection_cx, request(43)).unwrap());
            drop(dropped);
            let limited = Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(1));
            let result = match driver {
                "execute" => executor.execute(&limited, request(43)).map(drop),
                "drive" => executor.drive(&limited),
                "wait" => executor
                    .wait(&limited, waiting.as_mut().unwrap())
                    .map(|_| ()),
                _ => unreachable!(),
            };
            assert_eq!(
                result
                    .expect_err("control maintenance exhausts the local caller")
                    .code,
                McpErrorCode::RequestCancelled
            );
            let expected_controls = if driver == "wait" { 2 } else { 1 };
            let committed_requests = if driver == "wait" { 3 } else { 2 };
            {
                let state = executor.state.borrow();
                assert!(state.terminal_error.get().is_none());
                assert_eq!(state.transport.sent.len(), committed_requests);
                assert_eq!(state.transport.received.len(), 1);
                assert_eq!(state.pending.len(), 1);
                assert_eq!(state.deferred_cancellations.len(), expected_controls);
                assert!(
                    state
                        .pending
                        .contains_key(&RequestId::Number(42).correlation_key().unwrap())
                );
            }

            assert_eq!(
                executor
                    .wait(&connection_cx, &mut sibling)
                    .expect("live connection service still completes the untouched sibling")
                    .id,
                Some(RequestId::Number(42))
            );
            let state = executor.state.borrow();
            assert!(state.terminal_error.get().is_none());
            assert!(state.pending.is_empty());
            assert!(state.deferred_cancellations.is_empty());
            assert_eq!(
                state.transport.sent.len(),
                committed_requests + expected_controls
            );
            assert!(state.transport.received.is_empty());
        }
    }

    #[test]
    fn finite_poll_budget_bounds_memory_transport_service_turns() {
        for driver in ["execute", "drive", "wait"] {
            for quota in [1, 16] {
                let connection_cx = Cx::for_testing();
                let (transport, mut peer) =
                    fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
                let executor = RequestExecutor::new(transport);
                let abandoned = executor.execute(&connection_cx, request(41)).unwrap();
                let mut sibling = executor.execute(&connection_cx, request(42)).unwrap();
                let mut waiting = (driver == "wait")
                    .then(|| executor.execute(&connection_cx, request(43)).unwrap());
                for id in 41..=if waiting.is_some() { 43 } else { 42 } {
                    let JsonRpcMessage::Request(received) = peer.recv(&connection_cx).unwrap()
                    else {
                        panic!("application request reaches the real peer");
                    };
                    assert_eq!(received.id, Some(RequestId::Number(id)));
                }
                drop(abandoned);
                peer.send(
                    &connection_cx,
                    &response(42, serde_json::json!({"sibling": true})),
                )
                .unwrap();
                if waiting.is_some() {
                    peer.send(
                        &connection_cx,
                        &response(43, serde_json::json!({"waiting": true})),
                    )
                    .unwrap();
                }
                let caller =
                    Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(quota));
                let mut started = None;
                let result = match driver {
                    "execute" => executor.execute(&caller, request(43)).map(|execution| {
                        started = Some(execution);
                    }),
                    "drive" => executor.drive(&caller),
                    "wait" => executor
                        .wait(&caller, waiting.as_mut().unwrap())
                        .map(|response| {
                            assert_eq!(response.id, Some(RequestId::Number(43)));
                        }),
                    _ => unreachable!(),
                };
                if quota == 1 {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                    let state = executor.state.borrow();
                    assert_eq!(state.pending.len(), 1);
                    assert!(
                        state
                            .pending
                            .contains_key(&RequestId::Number(42).correlation_key().unwrap())
                    );
                    assert_eq!(
                        state.deferred_cancellations.len(),
                        if driver == "wait" { 2 } else { 1 }
                    );
                } else {
                    result.expect("changing only the quota admits the same real transport work");
                    assert!(executor.state.borrow().deferred_cancellations.is_empty());
                }
                assert!(executor.terminal_error().is_none());
                assert!(!caller.is_cancel_requested());
                assert_eq!(caller.budget().poll_quota, quota);
                assert_eq!(
                    executor.wait(&connection_cx, &mut sibling).unwrap().result,
                    Some(serde_json::json!({"sibling": true}))
                );
                assert!(executor.state.borrow().deferred_cancellations.is_empty());
                let JsonRpcMessage::Request(control) = peer.recv(&connection_cx).unwrap() else {
                    panic!("the abandoned owner's cancellation reaches the real peer");
                };
                assert_eq!(control.method, "notifications/cancelled");
                assert_eq!(control.params.unwrap()["requestId"], 41);
                if quota == 1 && driver == "wait" {
                    let JsonRpcMessage::Request(control) = peer.recv(&connection_cx).unwrap()
                    else {
                        panic!("the cancelled wait has its own control");
                    };
                    assert_eq!(control.method, "notifications/cancelled");
                    assert_eq!(control.params.unwrap()["requestId"], 43);
                }
                if let Some(mut execution) = started {
                    let JsonRpcMessage::Request(application) = peer.recv(&connection_cx).unwrap()
                    else {
                        panic!("the admitted application follows maintenance");
                    };
                    assert_eq!(application.id, Some(RequestId::Number(43)));
                    peer.send(
                        &connection_cx,
                        &response(43, serde_json::json!({"new": true})),
                    )
                    .unwrap();
                    assert_eq!(
                        executor.wait(&connection_cx, &mut execution).unwrap().id,
                        Some(RequestId::Number(43))
                    );
                }
                assert!(executor.pending_records().is_empty());
                assert!(executor.terminal_error().is_none());
            }
        }
    }

    #[test]
    fn finite_poll_budget_distinguishes_local_admission_from_runtime_masking() {
        for quota in [1, 16] {
            for cancelled in [false, true] {
                let connection_cx = Cx::for_testing();
                let (transport, mut peer) =
                    fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
                let executor = RequestExecutor::new(transport);
                let mut sibling = executor.execute(&connection_cx, request(41)).unwrap();
                peer.recv(&connection_cx).unwrap();
                let caller =
                    Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(quota));
                caller.set_cancel_requested(cancelled);

                let result = caller.masked(|| executor.execute(&caller, request(42)));
                if quota == 1 {
                    assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                } else {
                    let mut admitted = result.expect("runtime cancellation is masked at admission");
                    let JsonRpcMessage::Request(application) = peer.recv(&connection_cx).unwrap()
                    else {
                        panic!("the masked call with sufficient local budget reaches the peer");
                    };
                    assert_eq!(application.id, Some(RequestId::Number(42)));
                    executor.cancel(&connection_cx, &mut admitted).unwrap();
                    let JsonRpcMessage::Request(control) = peer.recv(&connection_cx).unwrap()
                    else {
                        panic!("the admitted execution retains its cancellation owner");
                    };
                    assert_eq!(control.method, "notifications/cancelled");
                    assert_eq!(control.params.unwrap()["requestId"], 42);
                }
                if cancelled {
                    assert_eq!(
                        executor.execute(&caller, request(44)).unwrap_err().code,
                        McpErrorCode::RequestCancelled,
                        "the same caller outside the runtime mask is refused"
                    );
                }
                assert_eq!(caller.is_cancel_requested(), cancelled);
                assert_eq!(caller.budget().poll_quota, quota);
                assert_eq!(executor.pending_records().len(), 1);
                assert!(executor.state.borrow().deferred_cancellations.is_empty());

                // A fresh request with live authority has a distinct ID from
                // both refusals, so a stray refused write cannot impersonate it.
                let mut next = executor.execute(&connection_cx, request(43)).unwrap();
                let JsonRpcMessage::Request(application) = peer.recv(&connection_cx).unwrap()
                else {
                    panic!("only the newly admitted application reaches the peer");
                };
                assert_eq!(application.id, Some(RequestId::Number(43)));
                peer.send(
                    &connection_cx,
                    &response(41, serde_json::json!({"sibling": true})),
                )
                .unwrap();
                peer.send(&connection_cx, &response(43, serde_json::json!({})))
                    .unwrap();
                executor.wait(&connection_cx, &mut next).unwrap();
                assert_eq!(
                    executor.wait(&connection_cx, &mut sibling).unwrap().result,
                    Some(serde_json::json!({"sibling": true}))
                );
                assert!(executor.pending_records().is_empty());
                assert!(executor.terminal_error().is_none());
            }
        }
    }

    #[test]
    fn finite_poll_budget_is_not_refilled_by_unrelated_peer_frames() {
        for quota in [3, 16] {
            let connection_cx = Cx::for_testing();
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
            let executor = RequestExecutor::new(transport);
            let mut waiting = executor.execute(&connection_cx, request(41)).unwrap();
            let mut sibling = executor.execute(&connection_cx, request(42)).unwrap();
            for _ in 0..2 {
                peer.recv(&connection_cx).unwrap();
            }
            peer.send(
                &connection_cx,
                &response(42, serde_json::json!({"sibling": true})),
            )
            .unwrap();
            peer.send(
                &connection_cx,
                &response(41, serde_json::json!({"waiting": true})),
            )
            .unwrap();
            let caller =
                Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(quota));
            let result = executor.wait(&caller, &mut waiting);
            if quota == 3 {
                assert_eq!(result.unwrap_err().code, McpErrorCode::RequestCancelled);
                assert_eq!(executor.state.borrow().deferred_cancellations.len(), 1);
            } else {
                assert_eq!(
                    result.unwrap().result,
                    Some(serde_json::json!({"waiting": true}))
                );
            }
            assert_eq!(
                executor.wait(&connection_cx, &mut sibling).unwrap().result,
                Some(serde_json::json!({"sibling": true}))
            );
            assert!(!caller.is_cancel_requested());
            assert_eq!(caller.budget().poll_quota, quota);
            assert!(executor.pending_records().is_empty());
            assert!(executor.terminal_error().is_none());
        }
    }

    #[test]
    fn finite_poll_budget_preserves_deferred_control_order() {
        let connection_cx = Cx::for_testing();
        let (transport, mut peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
        let executor = RequestExecutor::new(transport);
        let mut owners = Vec::new();
        for id in 41..=43 {
            owners.push(executor.execute(&connection_cx, request(id)).unwrap());
            peer.recv(&connection_cx).unwrap();
        }
        for owner in owners {
            drop(owner);
        }
        // Two polls admit the first control. The last poll enters maintenance
        // for the second control but must not rotate it behind the third.
        let limited = Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(3));
        executor.poll_timeouts_at(&limited, Instant::now()).unwrap();
        assert_eq!(executor.state.borrow().deferred_cancellations.len(), 2);
        let JsonRpcMessage::Request(first) = peer.recv(&connection_cx).unwrap() else {
            panic!("maintenance and write polls admit exactly the first queued control");
        };
        assert_eq!(first.method, "notifications/cancelled");
        assert_eq!(first.params.unwrap()["requestId"], 41);
        executor
            .poll_timeouts_at(&connection_cx, Instant::now())
            .unwrap();
        for id in 42..=43 {
            let JsonRpcMessage::Request(control) = peer.recv(&connection_cx).unwrap() else {
                panic!("remaining controls keep their original order");
            };
            assert_eq!(control.method, "notifications/cancelled");
            assert_eq!(control.params.unwrap()["requestId"], id);
        }
        assert!(executor.state.borrow().deferred_cancellations.is_empty());
        assert!(executor.pending_records().is_empty());
        assert!(executor.terminal_error().is_none());
        assert!(!limited.is_cancel_requested());
        assert_eq!(limited.budget().poll_quota, 3);
    }

    #[test]
    fn deferred_cancellation_is_flushed_before_expired_id_reuse() {
        let connection_cx = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        let mut executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        executor.tombstone_retention = Duration::ZERO;
        let mut old = executor.execute(&connection_cx, request(41)).unwrap();
        executor.cancel(&stopped, &mut old).unwrap();
        executor.poll_timeouts_at(&stopped, Instant::now()).unwrap();
        {
            let state = executor.state.borrow();
            assert!(state.tombstones.is_empty());
            assert_eq!(state.deferred_cancellations.len(), 1);
            assert_eq!(state.transport.sent.len(), 1);
        }
        let replacement = executor
            .execute(
                &connection_cx,
                JsonRpcRequest::new(
                    "tools/call",
                    Some(serde_json::json!({"replacement": true})),
                    RequestId::Integer("41e0".to_owned()),
                ),
            )
            .expect("live service flushes the old control before reusing its canonical ID");
        executor
            .poll_timeouts_at(&connection_cx, Instant::now())
            .unwrap();
        let state = executor.state.borrow();
        assert!(state.deferred_cancellations.is_empty());
        assert_eq!(state.transport.sent.len(), 3);
        let JsonRpcMessage::Request(control) = &state.transport.sent[1] else {
            panic!("old control precedes replacement commit");
        };
        assert_eq!(control.method, "notifications/cancelled");
        assert_eq!(control.params.as_ref().unwrap()["requestId"], 41);
        let JsonRpcMessage::Request(application) = &state.transport.sent[2] else {
            panic!("replacement commits only after the old control");
        };
        assert_eq!(application.id.as_ref(), Some(replacement.request_id()));
        assert!(state.terminal_error.get().is_none());
    }

    #[test]
    fn cancellation_racing_transport_send_remains_terminal_without_retry() {
        struct CancellingTransport {
            sent: Vec<JsonRpcMessage>,
            control_attempts: usize,
        }

        impl Transport for CancellingTransport {
            fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
                if matches!(message, JsonRpcMessage::Request(request)
                    if request.method == "notifications/cancelled")
                {
                    self.control_attempts += 1;
                    cx.set_cancel_requested(true);
                    return Err(TransportError::Cancelled);
                }
                self.sent.push(message.clone());
                Ok(())
            }

            fn recv(&mut self, _cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
                panic!("ambiguous cancellation-write failure must prevent further reads");
            }

            fn close(&mut self, _cx: &Cx) -> Result<(), TransportError> {
                Ok(())
            }
        }

        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(CancellingTransport {
            sent: Vec::new(),
            control_attempts: 0,
        });
        let mut cancelled = executor.execute(&cx, request(41)).unwrap();
        let mut sibling = executor.execute(&cx, request(42)).unwrap();
        executor
            .cancel(&cx, &mut cancelled)
            .expect_err("a generic transport error cannot prove that no control bytes committed");
        let live = Cx::for_testing();
        assert_eq!(
            executor.wait(&live, &mut cancelled).unwrap_err().code,
            McpErrorCode::RequestCancelled
        );
        assert!(executor.wait(&live, &mut sibling).is_err());
        executor.poll_timeouts_at(&live, Instant::now()).unwrap();
        let state = executor.state.borrow();
        assert_eq!(state.transport.control_attempts, 1);
        assert_eq!(state.transport.sent.len(), 2);
        assert!(state.deferred_cancellations.is_empty());
        assert!(state.pending.is_empty());
        assert!(state.terminal_error.get().is_some());
    }

    #[test]
    fn executor_timeout_batch_elects_all_expired_owners_before_failed_control_send() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let mut idle = executor.execute(&cx, request(41)).unwrap();
        let mut absolute = executor.execute(&cx, request(42)).unwrap();
        let mut live = executor.execute(&cx, request(43)).unwrap();
        let observed_at = Instant::now();
        {
            let mut state = executor.state.borrow_mut();
            state
                .pending
                .get_mut(&RequestId::Number(41).correlation_key().unwrap())
                .unwrap()
                .record
                .idle_deadline = observed_at;
            let absolute_owner = state
                .pending
                .get_mut(&RequestId::Number(42).correlation_key().unwrap())
                .unwrap();
            absolute_owner.record.idle_deadline = observed_at;
            absolute_owner.record.absolute_deadline = observed_at;
            state.transport.send_error = Some(std::io::ErrorKind::BrokenPipe);
        }
        assert!(executor.poll_timeouts_at(&cx, observed_at).is_err());
        {
            let state = executor.state.borrow();
            let idle_record = &state.terminal_records[&(idle.request_id.clone(), idle.generation)];
            let absolute_record =
                &state.terminal_records[&(absolute.request_id.clone(), absolute.generation)];
            let live_record = &state.terminal_records[&(live.request_id.clone(), live.generation)];
            assert_eq!(
                idle_record.terminal_reason,
                ExecutionTerminalReason::IdleTimeout
            );
            assert_eq!(
                absolute_record.terminal_reason,
                ExecutionTerminalReason::AbsoluteTimeout
            );
            assert_eq!(
                live_record.terminal_reason,
                ExecutionTerminalReason::ConnectionLost
            );
            assert_eq!(
                idle_record.cancellation_transport_attempts
                    + absolute_record.cancellation_transport_attempts,
                1,
                "only the first attempted control write fails, independent of owner iteration order"
            );
            assert_eq!(live_record.cancellation_transport_attempts, 0);
        }
        let events = executor.take_cancellation_events();
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|event| {
            event.request_id == RequestId::Number(41)
                && event.reason == ExecutionTerminalReason::IdleTimeout
        }));
        assert!(events.iter().any(|event| {
            event.request_id == RequestId::Number(42)
                && event.reason == ExecutionTerminalReason::AbsoluteTimeout
        }));
        for (execution, source) in [(&mut idle, "idle"), (&mut absolute, "absolute")] {
            let error = executor
                .wait(&cx, execution)
                .expect_err("each elapsed deadline wins");
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            assert_eq!(
                error.data,
                Some(serde_json::json!({"timeoutSource": source}))
            );
        }
        assert_eq!(
            executor
                .wait(&cx, &mut live)
                .expect_err("only the live sibling loses its connection")
                .code,
            McpErrorCode::InternalError,
        );
        assert!(executor.pending_records().is_empty());
        assert!(executor.terminal_records().is_empty());
    }

    #[test]
    fn unit_clt_01_b_positive() {
        assert_eq!(
            clt_01_b_manifest_digest().as_bytes(),
            &[
                0x8f, 0xae, 0x58, 0xf3, 0x7a, 0xe8, 0x54, 0xb1, 0x89, 0xc7, 0x42, 0x9a, 0x75, 0xd8,
                0xf7, 0x4b, 0x4b, 0x88, 0xda, 0x1e, 0x1d, 0xd7, 0xd5, 0x9a, 0x8d, 0x88, 0x0e, 0xd1,
                0x97, 0xa5, 0x78, 0xc6,
            ],
        );
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([
            Ok(JsonRpcMessage::Request(JsonRpcRequest::new(
                "sampling/createMessage",
                Some(serde_json::json!({"messages": [], "maxTokens": 9})),
                700,
            ))),
            Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                "notifications/progress",
                Some(serde_json::json!({"progressToken": 42, "progress": 0.5})),
            ))),
            Ok(response(42, serde_json::json!({"kind": "complete"}))),
        ]));
        let mut execution = executor
            .execute(&cx, request(42))
            .expect("public executor commits the request");

        executor.drive(&cx).expect("reverse request is retained");
        let reverse = executor.take_reverse_requests();
        assert_eq!(reverse.len(), 1);
        assert_eq!(reverse[0].request_id(), &RequestId::Number(700));
        executor
            .respond_to_reverse_request(&cx, &reverse[0], serde_json::json!({"ok": true}))
            .expect("reverse request receives a JSON-RPC result");

        let idle_before_progress = executor.pending_records()[0].idle_deadline;
        executor
            .drive(&cx)
            .expect("exact valid progress enters the request-owned stream");
        let stream = execution
            .take_stream_notifications()
            .expect("live execution owns its stream");
        assert_eq!(stream.len(), 1);
        assert_eq!(stream[0].method, "notifications/progress");
        assert!(executor.pending_records()[0].idle_deadline >= idle_before_progress);
        let final_response = executor
            .wait(&cx, &mut execution)
            .expect("stream notification precedes exact final response");
        assert_eq!(final_response.id, Some(RequestId::Number(42)));

        let explicit = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let mut explicitly_cancelled = explicit
            .execute(&cx, request(43))
            .expect("explicit-cancellation request commits");
        let caller_cancelled = Cx::for_testing();
        caller_cancelled.set_cancel_requested(true);
        assert_eq!(
            explicit
                .wait(&caller_cancelled, &mut explicitly_cancelled)
                .expect_err("caller cancellation selects and releases its exact waiter")
                .code,
            fastmcp_core::McpErrorCode::RequestCancelled,
        );
        assert_eq!(explicit.terminal_records().len(), 0);
        assert_eq!(
            explicit.take_cancellation_events(),
            vec![CancellationRequested {
                request_id: RequestId::Number(43),
                reason: ExecutionTerminalReason::CallerCancelled,
            }],
        );

        let timed = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let short = RequestTimeoutPolicy::new(Duration::from_millis(1), Duration::from_millis(2))
            .expect("bounded timeout policy");
        let mut idle_execution = timed
            .execute_with_timeout_policy(&cx, request(44), short)
            .expect("idle timeout request commits");
        let idle_deadline = timed.pending_records()[0].idle_deadline;
        timed
            .poll_timeouts_at(&cx, idle_deadline)
            .expect("idle deadline selects cancellation");
        let idle_error = timed.wait(&cx, &mut idle_execution).unwrap_err();
        assert_eq!(idle_error.code, McpErrorCode::RequestCancelled);
        assert_eq!(idle_error.message, "Request timed out at the idle deadline");
        assert_eq!(
            idle_error.data,
            Some(serde_json::json!({"timeoutSource": "idle"}))
        );
        assert_eq!(
            timed.take_cancellation_events()[0].reason,
            ExecutionTerminalReason::IdleTimeout,
        );

        let absolute = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let flood_policy =
            RequestTimeoutPolicy::new(Duration::from_secs(1), Duration::from_millis(2))
                .expect("bounded absolute timeout policy");
        let mut absolute_execution = absolute
            .execute_with_timeout_policy(&cx, request(45), flood_policy)
            .expect("absolute timeout request commits");
        let absolute_deadline = absolute.pending_records()[0].absolute_deadline;
        absolute
            .poll_timeouts_at(&cx, absolute_deadline)
            .expect("absolute deadline cannot be reset by peer activity");
        let absolute_error = absolute.wait(&cx, &mut absolute_execution).unwrap_err();
        assert_eq!(absolute_error.code, McpErrorCode::RequestCancelled);
        assert_eq!(
            absolute_error.message,
            "Request timed out at the absolute deadline"
        );
        assert_eq!(
            absolute_error.data,
            Some(serde_json::json!({"timeoutSource": "absolute"}))
        );
        assert_eq!(
            absolute.take_cancellation_events()[0].reason,
            ExecutionTerminalReason::AbsoluteTimeout,
        );

        let subscription = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut subscribed = subscription
            .execute(
                &cx,
                JsonRpcRequest::new(SUBSCRIPTIONS_LISTEN, Some(serde_json::json!({})), 46),
            )
            .expect("subscription-owned request commits");
        subscription
            .accept_subscription_teardown(&cx, &mut subscribed)
            .expect("accepted teardown selects local cancellation");
        assert!(subscription.wait(&cx, &mut subscribed).is_err());
        assert_eq!(
            subscription.take_cancellation_events()[0].reason,
            ExecutionTerminalReason::PeerSubscriptionTeardown,
        );

        let mut pagination = OpaquePagination::new(PaginationBounds::default(), Instant::now());
        assert!(
            pagination
                .accept_page(Some(String::new()), 0, 0, Instant::now())
                .expect("empty opaque cursor remains present")
        );
        assert_eq!(pagination.next_cursor(), Some(""));
        assert!(
            pagination
                .accept_page(Some(String::new()), 0, 0, Instant::now())
                .expect("repeated opaque cursor remains present")
        );
        assert!(
            !pagination
                .accept_page(None, 0, 0, Instant::now())
                .expect("only cursor absence completes pagination")
        );

        let shutdown = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let mut closing = shutdown
            .execute(&cx, request(47))
            .expect("shutdown-owned request commits");
        shutdown
            .shutdown(&cx)
            .expect("bounded shutdown closes transport");
        assert!(shutdown.wait(&cx, &mut closing).is_err());
        assert_eq!(shutdown.terminal_records().len(), 0);
    }

    #[test]
    fn unit_clt_01_b_planted_negative() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new([Ok(JsonRpcMessage::Request(
            JsonRpcRequest::notification(
                "notifications/progress",
                Some(serde_json::json!({"progressToken": 101, "progress": 0.5})),
            ),
        ))]));
        let mut execution = executor
            .execute(&cx, request(100))
            .expect("baseline request commits");
        let before = executor.pending_records();
        executor
            .drive(&cx)
            .expect("changing only the progress token leaves the owner untouched");
        assert_eq!(executor.pending_records(), before);
        assert!(
            execution
                .take_stream_notifications()
                .expect("unrelated progress has no stream owner")
                .is_empty()
        );
        assert_eq!(executor.take_notifications().len(), 1);
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(executor.take_cancellation_events().len(), 0);
    }

    #[test]
    fn request_executor_clone_preserves_raw_results_and_prompt_drop_cancellation() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let clone = executor.clone();
        assert_eq!(clone.result_peer_era(), ResultPeerEra::Modern);

        let mut completed = executor
            .execute(&cx, request(80))
            .expect("primary clone commits its request");
        let dropped = clone
            .execute(&cx, request(81))
            .expect("secondary clone shares the same multiplexed core");
        let raw_result = r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#;
        let typed_result: Value = serde_json::from_str(raw_result).expect("raw result is JSON");
        clone
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(RequestId::Number(80), typed_result),
                Some(raw_result.to_owned()),
            )
            .expect("raw routing admits the completed owner's matching source");
        let (_, preserved_raw_result) = executor
            .wait_with_raw_result(&cx, &mut completed)
            .expect("a response routed by one clone belongs to the exact owner");
        assert_eq!(preserved_raw_result.as_deref(), Some(raw_result));

        drop(dropped);
        assert_eq!(executor.pending_records().len(), 0);
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(
            executor.take_cancellation_events(),
            vec![CancellationRequested {
                request_id: RequestId::Number(81),
                reason: ExecutionTerminalReason::CallerDropped,
            }],
        );

        assert_eq!(executor.state.borrow().transport.sent.len(), 2);
        clone
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(81),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("the raw ingress drains cancellation before discarding the tombstoned final");
        let state = executor.state.borrow();
        assert_eq!(state.transport.sent.len(), 3);
        let JsonRpcMessage::Request(cancellation) = &state.transport.sent[2] else {
            panic!("the dropped owner emits a cancellation notification");
        };
        assert_eq!(
            cancellation
                .params
                .as_ref()
                .and_then(|params| params.get("requestId")),
            Some(&Value::from(81)),
        );
    }

    #[test]
    fn submitted_result_rejects_ambiguous_source_without_retiring_sibling() {
        let valid = r#"{"resultType":"complete","opaque":{"count":7}}"#;
        for bad in [
            r#"{"resultType":"complete","opaque":{"count":6,"c\u006funt":7}}"#,
            r#"{"resultType":"complete","opaque":{"count":{"$serde_json::private::Number":"7"}}}"#,
        ] {
            let cx = Cx::for_testing();
            let executor = RequestExecutor::with_result_peer_era(
                ScriptedTransport::new(std::iter::empty()),
                ResultPeerEra::Modern,
            );
            let mut rejected = executor.execute(&cx, request(82)).unwrap();
            let mut sibling = executor.execute(&cx, request(83)).unwrap();
            let value: Value = serde_json::from_str(valid).unwrap();
            // Comparing only materialized values cannot distinguish the two.
            assert_eq!(serde_json::from_str::<Value>(bad).unwrap(), value);
            let route = |id, source: &str| {
                executor
                    .route_response_with_raw_result(
                        &cx,
                        JsonRpcResponse::success(RequestId::Number(id), value.clone()),
                        Some(source.to_owned()),
                    )
                    .unwrap();
            };
            route(82, bad);
            let error = executor
                .wait_with_raw_result(&cx, &mut rejected)
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert_eq!(error.message, "Peer final result source is not valid JSON");
            assert!(
                executor
                    .try_take_response_with_raw_result(&mut sibling)
                    .unwrap()
                    .is_none()
            );
            route(83, valid);
            let (response, retained) = executor.wait_with_raw_result(&cx, &mut sibling).unwrap();
            assert_eq!(response.result, Some(value));
            assert_eq!(retained.as_deref(), Some(valid));
        }
    }

    #[test]
    fn request_executor_raw_result_mismatch_rejects_only_its_owner() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut rejected = executor
            .execute(&cx, request(82))
            .expect("first owner commits");
        let mut admitted = executor
            .execute(&cx, request(83))
            .expect("second owner commits");
        let raw_result = r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#;
        let admitted_result: Value = serde_json::from_str(raw_result).expect("raw result is JSON");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(82),
                    serde_json::json!({"resultType":"complete","opaque":{"decimal":12001}}),
                ),
                Some(raw_result.to_owned()),
            )
            .expect("mismatched raw source is routed to its exact owner");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(RequestId::Number(83), admitted_result),
                Some(raw_result.to_owned()),
            )
            .expect("matching raw source is routed to its exact owner");

        assert_eq!(
            executor
                .wait_with_raw_result(&cx, &mut rejected)
                .expect_err("changing only the typed result rejects its owner")
                .code,
            McpErrorCode::InvalidRequest,
        );
        let (_, preserved_raw_result) = executor
            .wait_with_raw_result(&cx, &mut admitted)
            .expect("the exact sibling result remains admitted");
        assert_eq!(preserved_raw_result.as_deref(), Some(raw_result));
        assert_eq!(
            executor
                .execute(&cx, request(82))
                .expect_err("a peer-protocol terminal outcome also retires its canonical ID")
                .code,
            McpErrorCode::InvalidRequest,
        );
    }

    #[test]
    fn normal_drive_never_fabricates_a_raw_result_source() {
        let cx = Cx::for_testing();
        let raw_result = r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#;
        let typed_result: Value = serde_json::from_str(raw_result).expect("raw result is JSON");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([Ok(JsonRpcMessage::Response(JsonRpcResponse::success(
                RequestId::Number(84),
                typed_result,
            )))]),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute(&cx, request(84))
            .expect("normal transport request commits");

        let (_, retained_source) = executor
            .wait_with_raw_result(&cx, &mut execution)
            .expect("normal drive preserves the typed response for the waiter");
        assert!(retained_source.is_none());
    }

    #[test]
    fn drive_preserves_null_success_for_both_reader_modes() {
        // The listen owner takes the raw result before method-specific
        // validation. An RPC-level null must reach it as a present token.
        for external in [false, true] {
            let cx = Cx::for_testing();
            let bytes = br#"{"jsonrpc":"2.0","id":2,"result": null}"#;
            let frame = ReceivedTransportFrame::admit(bytes.as_slice()).unwrap();
            let queued = (!external).then(|| Ok(frame.clone()));
            let executor = RequestExecutor::with_source_frame_receiver(
                ScriptedTransport::with_source_frames(queued),
                ResultPeerEra::Modern,
                Some(receive_scripted_source_frame),
            );
            let mut listen = executor
                .execute(
                    &cx,
                    JsonRpcRequest::new(
                        SUBSCRIPTIONS_LISTEN,
                        Some(serde_json::json!({"notifications":{"toolsListChanged":true}})),
                        2,
                    ),
                )
                .unwrap();
            let mut sibling = executor.execute(&cx, request(3)).unwrap();
            if external {
                executor.drive_frame(&cx, frame).unwrap();
            } else {
                executor.drive(&cx).unwrap();
            }
            let (response, raw) = executor
                .try_take_response_with_raw_result(&mut listen)
                .unwrap()
                .unwrap();
            assert_eq!(response.result, Some(serde_json::Value::Null));
            assert_eq!(raw.as_deref(), Some("null"));
            assert!(
                executor
                    .try_take_response_with_raw_result(&mut sibling)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn responses_keep_their_own_ingress_times_when_consumed_out_of_order() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut first = executor.execute(&cx, request(84)).unwrap();
        let mut second = executor.execute(&cx, request(85)).unwrap();
        let earlier = Instant::now();
        let later = earlier + Duration::from_millis(1);
        let raw = r#"{"resultType":"complete","opaque":1.20e+4}"#;
        for (id, instant) in [(84, earlier), (85, later)] {
            let frame = ReceivedTransportFrame::admit(
                format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{raw}}}"#)
                    .into_bytes()
                    .into_boxed_slice(),
            )
            .unwrap();
            let failure = executor
                .drive_frame_observed(&cx, frame, Some(instant))
                .unwrap();
            assert!(failure.is_none());
        }
        for (owner, id, expected) in [(&mut second, 85, later), (&mut first, 84, earlier)] {
            let (response, source, stream, received_at) =
                executor.try_take_received_response(owner).unwrap().unwrap();
            assert_eq!(response.id, Some(RequestId::Number(id)));
            assert_eq!(source.as_deref(), Some(raw));
            assert!(stream.is_empty());
            assert_eq!(received_at, expected);
            assert!(executor.try_take_response(owner).is_err());
        }
    }

    #[test]
    fn drive_frame_preserves_the_exact_result_source_for_its_request_owner() {
        let cx = Cx::for_testing();
        let raw_result = r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#;
        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":84,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("one complete source frame is admitted before executor routing");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute(&cx, request(84))
            .expect("request commits before the source-preserving ingress frame");

        executor
            .drive_frame(&cx, frame)
            .expect("the admitted frame completes only its exact request owner");

        let (response, retained_source) = executor
            .wait_with_raw_result(&cx, &mut execution)
            .expect("the request owner retains its admitted source result");
        assert_eq!(response.id, Some(RequestId::Number(84)));
        assert_eq!(retained_source.as_deref(), Some(raw_result));
    }

    #[test]
    fn drive_frame_retains_a_listen_complete_source_instead_of_generic_complete_decode() {
        let cx = Cx::for_testing();
        let raw_result =
            r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":2}}"#;
        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":2,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("one listen terminal source frame is admitted before executor routing");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut listen = executor
            .execute(
                &cx,
                JsonRpcRequest::new(
                    SUBSCRIPTIONS_LISTEN,
                    Some(serde_json::json!({"notifications":{"toolsListChanged":true}})),
                    2,
                ),
            )
            .expect("listen request commits before its terminal frame");
        executor
            .drive_frame(&cx, frame)
            .expect("a listen terminal is not forced through generic complete-result decoding");
        let (response, retained_source) = executor
            .try_take_response_with_raw_result(&mut listen)
            .expect("typed listen surface can take the retained source")
            .expect("the listen terminal is already routed");
        assert_eq!(response.id, Some(RequestId::Number(2)));
        assert_eq!(retained_source.as_deref(), Some(raw_result));
    }

    #[test]
    fn drive_frame_rejects_a_listen_complete_payload_on_an_ordinary_tools_call() {
        let cx = Cx::for_testing();
        let raw_result =
            r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":2}}"#;
        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":2,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("one listen-shaped complete frame is admitted before executor routing");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut call = executor
            .execute(&cx, request(2))
            .expect("ordinary tools/call commits before the listen-shaped payload");
        executor
            .drive_frame(&cx, frame)
            .expect("the protocol failure is retained on the request owner");
        let error = executor
            .try_take_response_with_raw_result(&mut call)
            .expect_err("changing only the method must reject a listen complete payload");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(error.message, "Peer final result failed protocol decoding");
    }

    #[test]
    fn source_aware_executor_drive_retains_the_exact_result_source() {
        let cx = Cx::for_testing();
        let raw_result = r#"{"resultType":"complete","opaque":{"decimal":7.30e-2}}"#;
        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":84,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("the selected-reader source frame is admitted");
        let executor = RequestExecutor::with_source_frame_receiver(
            ScriptedTransport::with_source_frames([Ok(frame)]),
            ResultPeerEra::Modern,
            Some(receive_scripted_source_frame),
        );
        let mut execution = executor
            .execute(&cx, request(84))
            .expect("source-aware request commits before its response is read");

        let (_, retained_source) = executor
            .wait_with_raw_result(&cx, &mut execution)
            .expect("the executor's one source-aware reader retains raw result spelling");
        assert_eq!(retained_source.as_deref(), Some(raw_result));
    }

    #[test]
    fn externally_driven_completion_makes_wait_observe_state_without_reading() {
        let cx = Cx::for_testing();
        let queued_self_reader_frame = ReceivedTransportFrame::admit(
            br#"{"jsonrpc":"2.0","id":999,"result":{"resultType":"complete"}}"#
                .to_vec()
                .into_boxed_slice(),
        )
        .expect("the unused self-reader frame is admitted");
        let raw_result = r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#;
        let externally_driven_frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":85,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("the external completion frame is admitted");
        let executor = RequestExecutor::with_source_frame_receiver(
            ScriptedTransport::with_source_frames([Ok(queued_self_reader_frame)]),
            ResultPeerEra::Modern,
            Some(receive_scripted_source_frame),
        );
        let mut execution = executor
            .execute(&cx, request(85))
            .expect("owner commits before selected ingress dispatch");

        executor
            .drive_frame(&cx, externally_driven_frame)
            .expect("the external sole reader completes its request owner");
        let (_, retained_source) = executor
            .wait_with_raw_result(&cx, &mut execution)
            .expect("wait consumes the already-routed outcome without another transport read");

        assert_eq!(retained_source.as_deref(), Some(raw_result));
        assert_eq!(executor.state.borrow().transport.received_frames.len(), 1);
    }

    #[test]
    fn externally_driven_ingress_rejects_a_forced_second_self_reader() {
        let cx = Cx::for_testing();
        let queued_self_reader_frame = ReceivedTransportFrame::admit(
            br#"{"jsonrpc":"2.0","id":86,"result":{"resultType":"complete"}}"#
                .to_vec()
                .into_boxed_slice(),
        )
        .expect("the competing self-reader frame is admitted");
        let external_progress = ReceivedTransportFrame::admit(
            br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":86,"progress":0.5}}"#
                .to_vec()
                .into_boxed_slice(),
        )
        .expect("the external owner first claims ingress");
        let executor = RequestExecutor::with_source_frame_receiver(
            ScriptedTransport::with_source_frames([Ok(queued_self_reader_frame)]),
            ResultPeerEra::Modern,
            Some(receive_scripted_source_frame),
        );
        let mut execution = executor
            .execute(&cx, request(86))
            .expect("request commits before the forced two-reader attempt");

        executor
            .drive_frame(&cx, external_progress)
            .expect("external frame claims the sole ingress owner");
        let error = executor
            .drive(&cx)
            .expect_err("a self-reader cannot consume a frame after external ingress is selected");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.state.borrow().transport.received_frames.len(), 1);
        assert_eq!(
            execution
                .take_stream_notifications()
                .expect("the external owner retains its progress")
                .len(),
            1
        );
        let error = executor
            .wait(&cx, &mut execution)
            .expect_err("a pending external execution must not make wait read transport");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.state.borrow().transport.received_frames.len(), 1);
    }

    #[test]
    fn drive_frame_routes_matching_progress_to_its_request_owner() {
        let cx = Cx::for_testing();
        let frame = ReceivedTransportFrame::admit(
            br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":85,"progress":0.5}}"#
                .to_vec()
                .into_boxed_slice(),
        )
        .expect("matching progress frame is admitted before routing");
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let mut execution = executor
            .execute(&cx, request(85))
            .expect("matching-progress request commits");

        executor
            .drive_frame(&cx, frame)
            .expect("matching progress routes without a second reader");

        let stream = execution
            .take_stream_notifications()
            .expect("live owner retains its matching progress");
        assert_eq!(stream.len(), 1);
        assert_eq!(stream[0].method, "notifications/progress");
        assert!(executor.take_notifications().is_empty());
    }

    #[test]
    fn drive_frame_wrong_progress_token_is_not_owned_by_the_adjacent_request() {
        let cx = Cx::for_testing();
        let frame = ReceivedTransportFrame::admit(
            br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":86,"progress":0.5}}"#
                .to_vec()
                .into_boxed_slice(),
        )
        .expect("near-identical progress frame is admitted before routing");
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let mut execution = executor
            .execute(&cx, request(85))
            .expect("only the request ID differs from the matching positive");
        let pending_before = executor.pending_records();

        executor
            .drive_frame(&cx, frame)
            .expect("foreign progress remains connection-level activity");

        assert_eq!(executor.pending_records(), pending_before);
        assert!(
            execution
                .take_stream_notifications()
                .expect("foreign progress has no request owner")
                .is_empty()
        );
        assert_eq!(executor.take_notifications().len(), 1);
    }

    #[test]
    fn drive_frame_flushes_dropped_owner_cancellation_before_its_late_final() {
        let cx = Cx::for_testing();
        let raw_result = r#"{"resultType":"complete"}"#;
        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":87,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("late final source is admitted before routing");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let dropped = executor
            .execute(&cx, request(87))
            .expect("owner commits before its request-owned handle drops");
        drop(dropped);

        executor
            .drive_frame(&cx, frame)
            .expect("the sole ingress frame first drains the dropped owner's cancellation");

        assert_eq!(executor.pending_records().len(), 0);
        assert_eq!(executor.take_uncorrelated_responses().len(), 0);
        assert_eq!(
            executor.take_cancellation_events(),
            vec![CancellationRequested {
                request_id: RequestId::Number(87),
                reason: ExecutionTerminalReason::CallerDropped,
            }],
        );
        let state = executor.state.borrow();
        assert_eq!(state.transport.sent.len(), 2);
        let JsonRpcMessage::Request(cancellation) = &state.transport.sent[1] else {
            panic!("dropped execution emits one modern cancellation control");
        };
        assert_eq!(cancellation.method, "notifications/cancelled");
    }

    #[test]
    fn completed_canonical_id_blocks_alias_reuse_until_tombstone_expiry() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut completed = executor
            .execute(&cx, request(85))
            .expect("baseline request commits");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Integer("85e0".to_owned()),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("a numeric response alias completes the baseline owner");

        let alias = || {
            JsonRpcRequest::new(
                "tools/call",
                Some(serde_json::json!({"id": "same-canonical-id"})),
                RequestId::Integer("85e0".to_owned()),
            )
        };
        assert_eq!(
            executor
                .execute(&cx, alias())
                .expect_err("an unconsumed terminal outcome retains its canonical ID")
                .code,
            McpErrorCode::InvalidRequest,
        );
        assert_eq!(
            executor
                .wait(&cx, &mut completed)
                .expect("baseline owner consumes its exact final response")
                .id,
            Some(RequestId::Integer("85e0".to_owned())),
        );
        assert_eq!(
            executor
                .execute(&cx, alias())
                .expect_err("consuming the terminal outcome cannot reopen its canonical ID")
                .code,
            McpErrorCode::InvalidRequest,
        );

        let key = RequestId::Number(85)
            .correlation_key()
            .expect("numeric test ID is canonical");
        executor
            .state
            .borrow_mut()
            .tombstones
            .get_mut(&key)
            .expect("normal terminal outcome retains a canonical tombstone")
            .expires_at = Instant::now();
        let mut replacement = executor
            .execute(&cx, alias())
            .expect("only tombstone expiry permits the canonical replacement");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(85),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("the post-expiry final belongs to the replacement owner");
        assert_eq!(
            executor
                .wait(&cx, &mut replacement)
                .expect("the canonical replacement receives its own final")
                .id,
            Some(RequestId::Number(85)),
        );
    }

    #[test]
    fn request_execution_debug_omits_caller_supplied_ids() {
        let cx = Cx::for_testing();
        let id = RequestId::String("private-correlation".to_owned());
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let request = JsonRpcRequest::new("ping", Some(serde_json::json!({})), id.clone());
        let mut owner = executor.execute(&cx, request).unwrap();
        for rendered in [format!("{owner:?}"), format!("{owner:#?}")] {
            assert!(rendered.contains("generation"));
            assert!(!rendered.contains("private-correlation"));
        }
        assert_eq!(owner.request_id(), &id);
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(id.clone(), serde_json::json!({})),
                Some("{}".to_owned()),
            )
            .unwrap();
        assert_eq!(executor.wait(&cx, &mut owner).unwrap().id, Some(id));
    }

    #[test]
    fn normal_terminal_late_duplicate_negative_cannot_complete_an_adjacent_owner() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut completed = executor
            .execute(&cx, request(86))
            .expect("baseline request commits");
        let raw_result = r#"{"resultType":"complete"}"#;
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(86),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(raw_result.to_owned()),
            )
            .expect("baseline owner receives its terminal response");
        executor
            .wait(&cx, &mut completed)
            .expect("baseline owner consumes its terminal response");
        let mut adjacent = executor
            .execute(&cx, request(87))
            .expect("an unrelated owner remains admissible");
        let pending_before_late_duplicate = executor.pending_records();

        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(86),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(raw_result.to_owned()),
            )
            .expect("changing only the late final ID targets the retired owner");
        assert_eq!(executor.pending_records(), pending_before_late_duplicate);
        assert!(!format!("{executor:?}").contains("resultType"));
        assert!(!format!("{adjacent:#?}").contains("resultType"));
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(87),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(raw_result.to_owned()),
            )
            .expect("only the adjacent owner's final may complete it");
        assert_eq!(
            executor
                .wait(&cx, &mut adjacent)
                .expect("the late duplicate cannot poison the adjacent owner")
                .id,
            Some(RequestId::Number(87)),
        );
        let late_duplicates = executor.take_uncorrelated_responses();
        assert_eq!(late_duplicates.len(), 1);
        assert_eq!(late_duplicates[0].id, Some(RequestId::Number(86)));
        assert_eq!(
            late_duplicates[0].result.as_ref().unwrap()["resultType"],
            "complete"
        );
    }

    #[test]
    fn numeric_aliases_share_admission_response_and_tombstone_ownership() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut owner = executor
            .execute(&cx, request(86))
            .expect("baseline numeric owner commits");

        let alias = JsonRpcRequest::new(
            "tools/call",
            Some(serde_json::json!({"id": "alias"})),
            RequestId::Integer("86e0".to_owned()),
        );
        let error = executor
            .execute(&cx, alias)
            .expect_err("a numeric alias cannot create a second pending owner");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.pending_records().len(), 1);
        assert_eq!(executor.state.borrow().transport.sent.len(), 1);

        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Integer("86e0".to_owned()),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("a numeric response alias completes the original owner");
        let response = executor
            .wait(&cx, &mut owner)
            .expect("the original owner receives its aliased final response");
        assert_eq!(response.id, Some(RequestId::Integer("86e0".to_owned())));

        let tombstoned = executor
            .execute(&cx, request(87))
            .expect("second owner commits before caller drop");
        drop(tombstoned);
        let alias = JsonRpcRequest::new(
            "tools/call",
            Some(serde_json::json!({"id": "tombstone-alias"})),
            RequestId::Integer("87e0".to_owned()),
        );
        let error = executor
            .execute(&cx, alias)
            .expect_err("a numeric alias cannot reuse a tombstoned owner");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Integer("87e0".to_owned()),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("a numeric alias is discarded by its matching tombstone");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(87),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("a second late numeric alias remains owned by the tombstone");
        let alias = JsonRpcRequest::new(
            "tools/call",
            Some(serde_json::json!({"id": "tombstone-second-late-alias"})),
            RequestId::Number(87),
        );
        let error = executor
            .execute(&cx, alias)
            .expect_err("a late response never consumes the tombstone before its expiry");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.pending_records().len(), 0);
        assert_eq!(executor.take_uncorrelated_responses().len(), 0);
    }

    #[test]
    fn numeric_alias_tombstone_expiry_allows_a_new_owner() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let dropped = executor
            .execute(&cx, request(89))
            .expect("baseline numeric owner commits before drop");
        drop(dropped);
        let key = RequestId::Number(89)
            .correlation_key()
            .expect("numeric test ID is canonical");
        executor
            .state
            .borrow_mut()
            .tombstones
            .get_mut(&key)
            .expect("dropped owner installs its tombstone")
            .expires_at = Instant::now();

        let mut replacement = executor
            .execute(
                &cx,
                JsonRpcRequest::new(
                    "tools/call",
                    Some(serde_json::json!({"id": "replacement-alias"})),
                    RequestId::Integer("89e0".to_owned()),
                ),
            )
            .expect("changing only tombstone expiry permits the canonical replacement");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(89),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("the expired canonical tombstone no longer suppresses its replacement");
        assert_eq!(
            executor
                .wait(&cx, &mut replacement)
                .expect("the replacement owns the post-expiry final")
                .id,
            Some(RequestId::Number(89)),
        );
    }

    #[test]
    fn shutdown_propagates_deferred_drop_cancellation_send_failure() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let dropped = executor
            .execute(&cx, request(88))
            .expect("owner commits before its prompt drop");
        drop(dropped);
        executor.state.borrow_mut().transport.send_error = Some(std::io::ErrorKind::BrokenPipe);

        let error = executor
            .shutdown(&cx)
            .expect_err("shutdown must expose deferred cancellation cleanup failure");
        assert_ne!(error.code, McpErrorCode::RequestCancelled);
        let state = executor.state.borrow();
        assert!(state.shutdown);
        assert!(state.terminal_error.get().is_some());
        assert!(state.deferred_cancellations.is_empty());
        assert!(state.pending.is_empty());
    }

    #[test]
    fn shutdown_propagates_active_owner_cancellation_send_failure() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::new(ScriptedTransport::new(std::iter::empty()));
        let active = executor
            .execute(&cx, request(90))
            .expect("owner commits before shutdown cancellation");
        executor.state.borrow_mut().transport.send_error = Some(std::io::ErrorKind::BrokenPipe);

        let error = executor
            .shutdown(&cx)
            .expect_err("shutdown must expose active-owner cancellation send failure");
        assert_ne!(error.code, McpErrorCode::RequestCancelled);
        let state = executor.state.borrow();
        assert!(state.shutdown);
        assert!(state.terminal_error.get().is_some());
        assert!(state.pending.is_empty());
        assert_eq!(state.terminal_records.len(), 1);
        drop(state);
        drop(active);
        assert_eq!(executor.terminal_records().len(), 0);
    }

    #[test]
    fn completed_terminal_state_is_released_on_consumption_but_correlation_retires_until_expiry() {
        let cx = Cx::for_testing();
        let mut executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        executor.max_correlations = 1;
        let mut first = executor
            .execute(&cx, request(91))
            .expect("first owner fits the bounded retained-correlation budget");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(91),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("first owner receives its terminal result");
        assert_eq!(executor.state.borrow().completed.len(), 1);
        assert_eq!(executor.terminal_records().len(), 1);
        assert_eq!(
            executor
                .execute(&cx, request(92))
                .expect_err("an unconsumed completed result occupies the bounded budget")
                .code,
            McpErrorCode::InternalError,
        );

        executor
            .wait(&cx, &mut first)
            .expect("consuming the terminal result releases its retained state");
        assert!(executor.state.borrow().completed.is_empty());
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(
            executor
                .execute(&cx, request(92))
                .expect_err("the retained tombstone occupies correlation capacity before expiry")
                .code,
            McpErrorCode::InternalError,
        );
        let first_key = RequestId::Number(91)
            .correlation_key()
            .expect("numeric test ID is canonical");
        executor
            .state
            .borrow_mut()
            .tombstones
            .get_mut(&first_key)
            .expect("normal terminal result retires its canonical correlation")
            .expires_at = Instant::now();
        let replacement = executor
            .execute(&cx, request(92))
            .expect("tombstone expiry releases capacity for the near-identical owner");
        drop(replacement);
    }

    #[test]
    fn contended_completed_drop_releases_capacity_and_stream_without_cancelling() {
        use send_admission::{assert_memory_empty, assert_request, take_queued};

        let cx = Cx::for_testing();
        for contended in [false, true] {
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let mut executor = RequestExecutor::new(transport);
            executor.max_correlations = 2;
            let first = executor.execute(&cx, request(41)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(41));
            peer.send(&cx, &sized_progress(41, 1, 256)).unwrap();
            let reply = response(41, serde_json::json!({"content":[]}));
            peer.send(&cx, &reply).unwrap();
            executor.drive(&cx).unwrap();
            executor.drive(&cx).unwrap();
            // The unread result plus the tombstone fill both slots.
            let refusal = executor.execute(&cx, request(42)).unwrap_err();
            assert_eq!(refusal.message, "Client response correlation limit reached");
            assert_eq!(executor.state.borrow().stream_notifications.bytes, 256);
            assert_memory_empty(&mut peer, &cx);
            let guard = contended.then(|| executor.state.borrow_mut());
            drop(first);
            drop(guard);

            // No timer adjustment or explicit cleanup before new admission.
            let mut next = executor.execute(&cx, request(42)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(42));
            assert!(executor.take_cancellation_events().is_empty());
            {
                let state = executor.state.borrow();
                assert_eq!(state.stream_notifications.bytes, 0);
                assert!(state.completed.is_empty());
                assert!(state.terminal_records.is_empty());
                assert!(state.terminal_retention.is_empty());
            }
            let retired = executor.execute(&cx, request(41)).unwrap_err();
            assert_eq!(retired.message, "Tombstoned request ID cannot be reused");
            peer.send(&cx, &reply).unwrap();
            peer.send(&cx, &response(42, serde_json::json!({"content":[]})))
                .unwrap();
            let (final_response, stream) = executor.wait_with_stream(&cx, &mut next).unwrap();
            assert_eq!(final_response.id, Some(RequestId::Number(42)));
            assert!(stream.is_empty());
            let duplicates = executor.take_uncorrelated_responses();
            assert_eq!(duplicates.len(), 1);
            assert_eq!(duplicates[0].id, Some(RequestId::Number(41)));
            assert_memory_empty(&mut peer, &cx);
        }
    }

    #[test]
    fn contended_terminal_drop_keeps_deferred_control_and_live_receipts() {
        use send_admission::{assert_cancellation, assert_memory_empty, assert_request, take_queued};

        let cx = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        let (transport, mut peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::new(transport);
        let mut first = executor.execute(&cx, request(41)).unwrap();
        let mut sibling = executor.execute(&cx, request(42)).unwrap();
        for id in [41, 42] {
            assert_request(take_queued(&mut peer, &cx), request(id));
        }
        peer.send(&cx, &response(42, serde_json::json!({"content":[]})))
            .unwrap();
        executor.drive(&cx).unwrap();
        executor.cancel(&stopped, &mut first).unwrap();
        assert_memory_empty(&mut peer, &cx);
        let guard = executor.state.borrow_mut();
        drop(first);
        drop(guard);
        let records = executor.terminal_records();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].terminal_reason,
            ExecutionTerminalReason::FinalResponse
        );
        executor.poll_timeouts_at(&cx, Instant::now()).unwrap();
        assert_cancellation(&mut peer, &cx, 41);
        let received = executor.try_take_response(&mut sibling).unwrap().unwrap();
        assert_eq!(received.id, Some(RequestId::Number(42)));
        assert_eq!(
            executor.take_cancellation_events(),
            vec![CancellationRequested {
                request_id: RequestId::Number(41),
                reason: ExecutionTerminalReason::CallerCancelled,
            }]
        );
        assert!(executor.terminal_records().is_empty());
        assert_memory_empty(&mut peer, &cx);
    }

    #[test]
    fn completed_terminal_retention_is_released_on_handle_drop_and_expiry() {
        let cx = Cx::for_testing();
        let mut executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        executor.max_correlations = 1;
        let completed = executor
            .execute(&cx, request(93))
            .expect("first owner fits the bounded retained-correlation budget");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(93),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("first owner receives its terminal result");
        drop(completed);
        assert!(executor.state.borrow().completed.is_empty());
        assert_eq!(executor.terminal_records().len(), 0);
        let completed_key = RequestId::Number(93)
            .correlation_key()
            .expect("numeric test ID is canonical");
        executor
            .state
            .borrow_mut()
            .tombstones
            .get_mut(&completed_key)
            .expect("dropping the completed handle preserves its response tombstone")
            .expires_at = Instant::now();

        let mut expired = executor
            .execute(&cx, request(94))
            .expect("the completed correlation releases capacity only after tombstone expiry");
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(94),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("sibling owner receives its terminal result");
        let key = (RequestId::Number(94), expired.generation());
        executor
            .state
            .borrow_mut()
            .terminal_retention
            .get_mut(&key)
            .unwrap()
            .expires_at = Instant::now();
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(
            executor
                .wait(&cx, &mut expired)
                .expect_err("changing only terminal retention to expired releases the outcome")
                .code,
            McpErrorCode::InternalError,
        );
        assert!(executor.state.borrow().completed.is_empty());
    }

    #[test]
    fn raw_routing_expired_owner_negative_discards_final_after_lifecycle_gates() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut expired = executor
            .execute(&cx, request(85))
            .expect("request commits before raw ingress");
        {
            let mut state = executor.state.borrow_mut();
            let pending = state
                .pending
                .get_mut(
                    &RequestId::Number(85)
                        .correlation_key()
                        .expect("numeric test ID is a valid correlation key"),
                )
                .expect("request remains pending before the planted deadline");
            pending.record.absolute_deadline = Instant::now();
        }

        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(85),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(r#"{"resultType":"complete"}"#.to_owned()),
            )
            .expect("raw ingress gates expiry before it considers the final response");

        let error = executor
            .wait(&cx, &mut expired)
            .expect_err("changing only the lifetime to expired rejects the final");
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert_eq!(error.message, "Request timed out at the absolute deadline");
        assert_eq!(
            error.data,
            Some(serde_json::json!({"timeoutSource": "absolute"}))
        );
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(executor.take_uncorrelated_responses().len(), 0);
        assert_eq!(executor.state.borrow().transport.sent.len(), 2);
    }

    #[test]
    fn raw_routing_late_dropped_response_negative_cannot_complete_adjacent_owner() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let dropped = executor
            .execute(&cx, request(86))
            .expect("first owner commits");
        drop(dropped);
        let mut adjacent = executor
            .execute(&cx, request(87))
            .expect("the next owner flushes the dropped owner's cancellation");
        let raw_result = r#"{"resultType":"complete"}"#;

        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(86),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(raw_result.to_owned()),
            )
            .expect("the tombstone consumes only its late raw final");
        assert_eq!(executor.pending_records().len(), 1);
        assert_eq!(
            executor.pending_records()[0].request_id,
            RequestId::Number(87)
        );

        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(87),
                    serde_json::json!({"resultType":"complete"}),
                ),
                Some(raw_result.to_owned()),
            )
            .expect("only the adjacent owner's exact raw final completes it");
        let response = executor
            .wait(&cx, &mut adjacent)
            .expect("late dropped response must not poison the adjacent owner");
        assert_eq!(response.id, Some(RequestId::Number(87)));
        assert_eq!(executor.take_uncorrelated_responses().len(), 0);
    }

    #[test]
    fn modern_executor_cancellation_omits_optional_final_metadata() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute(&cx, request(47))
            .expect("modern request commits before cancellation");

        executor
            .cancel(&cx, &mut execution)
            .expect("final cancellation needs no synthesized metadata");

        let state = executor.state.borrow();
        assert_eq!(state.transport.sent.len(), 2);
        let JsonRpcMessage::Request(cancellation) = &state.transport.sent[1] else {
            panic!("cancellation is a JSON-RPC notification");
        };
        assert!(cancellation.is_notification());
        assert_eq!(cancellation.method, "notifications/cancelled");
        let params = cancellation
            .params
            .as_ref()
            .expect("final cancellation carries parameters");
        assert_eq!(params.get("requestId"), Some(&serde_json::json!(47)));
        assert!(params.get("_meta").is_none());
        assert!(params.get("awaitCleanup").is_none());
    }

    #[test]
    fn malformed_modern_peer_cancellation_leaves_owner_state_unchanged() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                "notifications/cancelled",
                Some(serde_json::json!({"reason": "missing request ID"})),
            )))]),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute(&cx, request(48))
            .expect("baseline modern request commits");
        let pending_before = executor.pending_records();

        executor
            .drive(&cx)
            .expect("invalid peer cancellation is ignored without terminating the client");
        assert_eq!(executor.pending_records(), pending_before);
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(executor.take_cancellation_events().len(), 0);
        assert_eq!(executor.state.borrow().transport.sent.len(), 1);
        executor
            .cancel(&cx, &mut execution)
            .expect("the still-live owner remains locally cancellable");
    }

    #[test]
    fn unit_clt_01_final_result_stream_reverse_and_peer_cancellation_positive() {
        let cx = Cx::for_testing();
        let complete =
            serde_json::from_str(r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#)
                .expect("exact-number result is valid JSON");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([
                Ok(JsonRpcMessage::Request(JsonRpcRequest::new(
                    "sampling/createMessage",
                    Some(serde_json::json!({"messages": [], "maxTokens": 9})),
                    700,
                ))),
                Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/progress",
                    Some(serde_json::json!({"progressToken": 42, "progress": 0.5})),
                ))),
                Ok(response(42, complete)),
            ]),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute(&cx, request(42))
            .expect("request commits before peer traffic arrives");

        executor
            .drive(&cx)
            .expect("modern legacy-shaped reverse request is rejected");
        assert!(executor.take_reverse_requests().is_empty());
        {
            let state = executor.state.borrow();
            let sent = &state.transport.sent;
            assert_eq!(sent.len(), 2);
            let JsonRpcMessage::Response(rejection) = &sent[1] else {
                panic!("modern reverse request receives an error response");
            };
            assert_eq!(rejection.id, Some(RequestId::Number(700)));
            assert_eq!(
                rejection.error.as_ref().map(|error| error.code.clone()),
                Some(i32::from(McpErrorCode::MethodNotFound).into())
            );
        }

        let (decoded, diagnostic, stream) = executor
            .wait_decoded_with_stream(&cx, &mut execution)
            .expect("progress precedes a complete final result");
        assert!(diagnostic.is_none());
        assert_eq!(stream.len(), 1);
        assert_eq!(stream[0].method, "notifications/progress");
        assert!(matches!(decoded, DecodedResult::Complete(_)));
        let complete = match decoded {
            DecodedResult::Complete(complete) => complete,
            DecodedResult::InputRequired(_) | DecodedResult::Deferred(_) => return,
        };
        let opaque = complete
            .extras
            .members()
            .iter()
            .find(|member| member.name == "opaque")
            .expect("unknown result member is retained inertly");
        assert!(matches!(opaque.value, ExactJsonValue::Object(_)));
        let opaque = match &opaque.value {
            ExactJsonValue::Object(opaque) => opaque,
            ExactJsonValue::Null
            | ExactJsonValue::Bool(_)
            | ExactJsonValue::String(_)
            | ExactJsonValue::Number(_)
            | ExactJsonValue::Array(_) => return,
        };
        assert_eq!(
            opaque.get("decimal"),
            Some(&ExactJsonValue::Number("1.20e+4".to_owned()))
        );
        assert_eq!(executor.state.borrow().transport.sent.len(), 2);

        let cancelled = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([
                Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/cancelled",
                    Some(serde_json::json!({"requestId": 43, "reason": "peer text"})),
                ))),
                Ok(response(43, serde_json::json!({}))),
            ]),
            ResultPeerEra::Modern,
        );
        let mut cancelled_execution = cancelled
            .execute(&cx, request(43))
            .expect("request commits before peer cancellation");
        let pending_before = cancelled.pending_records();
        cancelled
            .drive(&cx)
            .expect("server cancellation for a non-subscription is ignored");
        assert_eq!(cancelled.pending_records(), pending_before);
        cancelled
            .wait(&cx, &mut cancelled_execution)
            .expect("the ordinary request remains owned by its terminal response");
        assert_eq!(cancelled.state.borrow().transport.sent.len(), 1);
        assert_eq!(cancelled.take_cancellation_events().len(), 0);
        assert!(cancelled.take_notifications().is_empty());
    }

    #[test]
    fn unit_clt_01_final_result_planted_negative_is_owner_scoped() {
        let cx = Cx::for_testing();
        let rejected = serde_json::from_str(r#"{"resultType":null,"opaque":{"decimal":1.20e+4}}"#)
            .expect("planted negative remains structurally valid JSON");
        let accepted =
            serde_json::from_str(r#"{"resultType":"complete","opaque":{"decimal":1.20e+4}}"#)
                .expect("near-identical positive remains valid JSON");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([Ok(response(60, rejected)), Ok(response(61, accepted))]),
            ResultPeerEra::Modern,
        );
        let mut rejected_execution = executor
            .execute(&cx, request(60))
            .expect("first request commits");
        let mut accepted_execution = executor
            .execute(&cx, request(61))
            .expect("second request commits");

        assert_eq!(
            executor
                .wait_decoded(&cx, &mut rejected_execution)
                .expect_err("only explicit null instead of complete is rejected")
                .code,
            McpErrorCode::InvalidRequest,
        );
        let (accepted, diagnostic) = executor
            .wait_decoded(&cx, &mut accepted_execution)
            .expect("the other owner remains eligible for its final result");
        assert!(diagnostic.is_none());
        assert!(matches!(accepted, DecodedResult::Complete(_)));
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(executor.state.borrow().transport.sent.len(), 2);
        assert_eq!(executor.take_uncorrelated_responses().len(), 0);
    }

    #[test]
    fn decoded_peer_errors_keep_exact_diagnostics_and_raw_waiters_keep_the_envelope() {
        let cx = Cx::for_testing();
        let (transport, _peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let mut decoded = executor.execute(&cx, request(60)).unwrap();
        let mut raw = executor.execute(&cx, request(61)).unwrap();
        let code = "-999999999999999999999999999999999999999999999";
        let refusal = fastmcp_protocol::JsonRpcError {
            code: code.parse().unwrap(),
            message: "peer refused".to_owned(),
            data: Some(serde_json::json!(["policy", 7])),
        };
        for id in [61, 60] {
            let reply = JsonRpcResponse::error(Some(RequestId::Number(id)), refusal.clone());
            executor
                .drive_frame(&cx, source_frame(JsonRpcMessage::Response(reply)))
                .unwrap();
        }
        let error = executor.wait_decoded(&cx, &mut decoded).unwrap_err();
        assert_eq!(error.code, McpErrorCode::InternalError);
        assert_eq!(error.message, refusal.message);
        let diagnostic = error.data.unwrap();
        assert_eq!(diagnostic["jsonrpcErrorCode"].to_string(), code);
        assert_eq!(
            diagnostic["jsonrpcErrorData"],
            serde_json::json!(["policy", 7])
        );
        let reply = executor.wait(&cx, &mut raw).unwrap();
        assert_eq!(reply.id, Some(RequestId::Number(61)));
        assert_eq!(reply.error, Some(refusal));
        assert!(executor.terminal_records().is_empty());
        assert!(executor.terminal_error().is_none());
    }

    #[cfg(feature = "tasks")]
    fn executor_input_task() -> Task {
        serde_json::from_value(serde_json::json!({
            "taskId":"task-1","status":"input_required","ttlMs":null,
            "createdAt":"2020-01-01T00:00:00Z","lastUpdatedAt":"2020-01-01T00:00:00Z",
            "inputRequests":{"roots":{"method":"roots/list"}}
        }))
        .unwrap()
    }

    #[cfg(feature = "tasks")]
    fn executor_task_control(method: &str, id: i64) -> JsonRpcRequest {
        let mut params = serde_json::json!({
            "_meta":fastmcp_protocol::FinalRequestMeta::new(
                fastmcp_protocol::ClientCapabilities::default()
            ),
            "taskId":"task-1"
        });
        if method == "tasks/update" {
            params["inputResponses"] = serde_json::json!({"roots":{"roots":[]}});
        }
        JsonRpcRequest::new(method, Some(params), id)
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn typed_task_waiters_propagate_peer_refusals_to_the_correct_owner() {
        let cx = Cx::for_testing();
        let (transport, _peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(8);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let task_id = TaskId::parse("task-1").unwrap();
        let mut call = executor
            .execute_task_tool_call(&cx, task_tool_call_request(72))
            .unwrap();
        let mut live = queued_task_listener(&executor, &cx, &task_id);
        let mut listen = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(74, &task_id))
            .unwrap();
        let mut get = executor
            .execute_tasks_get(&cx, executor_task_control("tasks/get", 75))
            .unwrap();
        let mut update = executor
            .execute_tasks_update(
                &cx,
                executor_task_control("tasks/update", 76),
                &executor_input_task(),
            )
            .unwrap();
        let mut cancel = executor
            .execute_tasks_cancel(&cx, executor_task_control("tasks/cancel", 77))
            .unwrap();
        let mut sibling = executor
            .execute_tasks_cancel(&cx, executor_task_control("tasks/cancel", 78))
            .unwrap();
        let success = response(78, serde_json::json!({"resultType":"complete"}));
        executor.drive_frame(&cx, source_frame(success)).unwrap();
        for id in (72..=77).rev() {
            let refusal = fastmcp_protocol::JsonRpcError {
                code: (-32602).into(),
                message: "peer refused".to_owned(),
                data: Some(serde_json::json!({"owner": id})),
            };
            let reply = JsonRpcResponse::error(Some(RequestId::Number(id)), refusal);
            executor
                .drive_frame(&cx, source_frame(JsonRpcMessage::Response(reply)))
                .unwrap();
        }
        // Updates admitted before the peer refusal still precede it.
        assert!(matches!(
            executor.try_take_task_subscription_event(&mut live),
            Ok(Some(StdioTaskSubscriptionEvent::Acknowledged(_)))
        ));
        assert!(matches!(
            executor.try_take_task_subscription_event(&mut live),
            Ok(Some(StdioTaskSubscriptionEvent::Notification(_)))
        ));
        let errors = [
            executor.wait_task_tool_call(&cx, &mut call).unwrap_err(),
            executor
                .try_take_task_subscription_event(&mut live)
                .unwrap_err(),
            executor
                .wait_tasks_subscription(&cx, &mut listen)
                .unwrap_err(),
            executor.wait_tasks_get(&cx, &mut get).unwrap_err(),
            executor.wait_tasks_update(&cx, &mut update).unwrap_err(),
            executor.wait_tasks_cancel(&cx, &mut cancel).unwrap_err(),
        ];
        for (id, error) in (72..=77).zip(errors) {
            assert_eq!(error.code, McpErrorCode::InvalidParams);
            assert_eq!(error.message, "peer refused");
            assert_eq!(error.data, Some(serde_json::json!({"owner": id})));
        }
        executor.wait_tasks_cancel(&cx, &mut sibling).unwrap();
        assert!(executor.terminal_records().is_empty());
        assert!(executor.state.borrow().task_subscriptions.is_empty());
        assert!(executor.terminal_error().is_none());
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn task_get_preserves_admitted_result_source_and_checks_task_identity() {
        let cx = Cx::for_testing();
        let nested =
            r#"{"x-first":1.2300e+4,"content":[],"x-last":123456789012345678901234567890}"#;
        for source in [false, true] {
            for id in ["task-1", "task-2"] {
                let (transport, _peer) =
                    fastmcp_transport::memory::create_memory_transport_pair_with_capacity(1);
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let mut get = executor
                    .execute_tasks_get(&cx, executor_task_control("tasks/get", 75))
                    .unwrap();
                let result = format!(
                    r#"{{"resultType":"complete","taskId":"{id}","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{nested}}}"#
                );
                let reply = JsonRpcResponse::success(
                    RequestId::Number(75),
                    serde_json::from_str(&result).unwrap(),
                );
                executor
                    .route_response_with_raw_result(&cx, reply, source.then_some(result))
                    .unwrap();
                let received = executor.wait_tasks_get(&cx, &mut get);
                if id == "task-1" {
                    let Task::Completed { result, .. } = received.unwrap().task else {
                        panic!("tasks/get must return the completed task");
                    };
                    if source {
                        assert_eq!(serde_json::to_string(&result).unwrap(), nested);
                    }
                } else {
                    let error = received.unwrap_err();
                    assert_eq!(error.code, McpErrorCode::InvalidRequest);
                    assert!(error.message.contains("taskId does not match"));
                }
                assert!(get.is_completed());
                assert!(executor.terminal_error().is_none());
            }
        }
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn task_executor_checks_the_original_envelope_before_registering_controls() {
        let cx = Cx::for_testing();
        let task = executor_input_task();
        for request in [
            executor_task_control("tasks/get", 72),
            executor_task_control("tasks/update", 72),
            executor_task_control("tasks/cancel", 72),
            task_tool_call_request(72),
            tasks_subscription_request(72, &task.base().task_id),
        ] {
            let executor = RequestExecutor::with_result_peer_era(
                ScriptedTransport::new([]),
                ResultPeerEra::Modern,
            );
            let start = |candidate| match request.method.as_str() {
                "tasks/get" => executor.execute_tasks_get(&cx, candidate),
                "tasks/update" => executor.execute_tasks_update(&cx, candidate, &task),
                "tasks/cancel" => executor.execute_tasks_cancel(&cx, candidate),
                TOOLS_CALL => executor.execute_task_tool_call(&cx, candidate),
                SUBSCRIPTIONS_LISTEN => executor.execute_tasks_subscription(&cx, candidate),
                _ => unreachable!(),
            };
            let mut wrong_version = request.clone();
            wrong_version.jsonrpc = "1.0".into();
            let mut invalid_id = request.clone();
            invalid_id.id = Some(RequestId::Integer("72.5".to_owned()));
            for malformed in [wrong_version, invalid_id] {
                assert!(matches!(
                    start(malformed),
                    Err(error) if error.code == McpErrorCode::InvalidParams
                ));
                let state = executor.state.borrow();
                assert_eq!(state.transport.io_calls, [0, 0, 0]);
                assert_eq!(state.next_generation, 0);
                assert!(state.pending.is_empty());
                assert!(state.task_subscriptions.is_empty());
                assert!(state.terminal_error.get().is_none());
            }
            let accepted = start(request.clone()).unwrap();
            assert_eq!(accepted.request_id(), &RequestId::Number(72));
            let state = executor.state.borrow();
            assert_eq!(state.transport.io_calls, [1, 0, 0]);
            let JsonRpcMessage::Request(sent) = &state.transport.sent[0] else {
                panic!("expected one corrected Task request");
            };
            assert_eq!(
                serde_json::to_vec(sent).unwrap(),
                serde_json::to_vec(&request).unwrap()
            );
        }
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn task_executor_admits_only_live_matching_or_empty_inputs() {
        use fastmcp_transport::memory::{
            MemoryTransport, create_memory_transport_pair_with_capacity,
        };
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let cx = Cx::for_testing();
        let mut task_cx = Context::from_waker(Waker::noop());
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
        let executor = RequestExecutor::with_source_frame_receiver(
            transport,
            ResultPeerEra::Modern,
            Some(MemoryTransport::recv_with_source),
        );
        let live = executor_input_task();
        let mut expired = live.clone();
        let Task::InputRequired { base, .. } = &mut expired else {
            unreachable!();
        };
        base.ttl_ms = Some(serde_json::from_value(serde_json::json!(1)).unwrap());
        let valid = executor_task_control("tasks/update", 72);
        let mut foreign = valid.clone();
        foreign.params.as_mut().unwrap()["inputResponses"] =
            serde_json::json!({"other":{"roots":[]}});
        for (snapshot, request, expected) in [
            (&expired, valid, McpErrorCode::InvalidRequest),
            (&live, foreign, McpErrorCode::InvalidParams),
        ] {
            assert!(matches!(
                executor.execute_tasks_update(&cx, request, snapshot),
                Err(error) if error.code == expected
            ));
            assert!(executor.pending_records().is_empty());
            assert!(executor.terminal_error().is_none());
            assert!(pin!(peer.recv_async(&cx)).poll(&mut task_cx).is_pending());
        }
        for (id, inputs) in [
            (72, serde_json::json!({"roots":{"roots":[]}})),
            (
                73,
                serde_json::json!({"roots":{"roots":[]},"other":{"roots":[]}}),
            ),
            (74, serde_json::json!({})),
        ] {
            let mut request = executor_task_control("tasks/update", id);
            request.params.as_mut().unwrap()["inputResponses"] = inputs.clone();
            let mut owner = executor.execute_tasks_update(&cx, request, &live).unwrap();
            let Poll::Ready(Ok(JsonRpcMessage::Request(sent))) =
                pin!(peer.recv_async(&cx)).poll(&mut task_cx)
            else {
                panic!("an admitted update must already be in the queue");
            };
            assert_eq!(sent.method, "tasks/update");
            assert_eq!(sent.id, Some(RequestId::Number(id)));
            let params = sent.params.unwrap();
            assert_eq!(params["taskId"], "task-1");
            assert_eq!(params["inputResponses"], inputs);
            let reply = response(id, serde_json::json!({"resultType":"complete"}));
            peer.send(&cx, &reply).unwrap();
            executor.wait_tasks_update(&cx, &mut owner).unwrap();
            assert!(executor.pending_records().is_empty());
        }
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn edited_task_status_is_refused_before_executor_registration() {
        let cx = Cx::for_testing();
        let executor = RequestExecutor::with_source_frame_receiver(
            ScriptedTransport::with_source_frames([Ok(source_frame(response(
                72,
                serde_json::json!({"resultType":"complete"}),
            )))]),
            ResultPeerEra::Modern,
            Some(receive_scripted_source_frame),
        );
        let valid = executor_input_task();
        let mut edited = valid.clone();
        let Task::InputRequired { base, .. } = &mut edited else {
            unreachable!();
        };
        base.status = fastmcp_protocol::FinalTaskStatus::Cancelled;
        let request = executor_task_control("tasks/update", 72);
        assert!(matches!(
            executor.execute_tasks_update(&cx, request.clone(), &edited),
            Err(error) if error.code == fastmcp_core::McpErrorCode::InvalidParams
        ));
        assert!(executor.state.borrow().transport.sent.is_empty());
        let mut execution = executor.execute_tasks_update(&cx, request, &valid).unwrap();
        executor.wait_tasks_update(&cx, &mut execution).unwrap();
        assert_eq!(executor.state.borrow().transport.sent.len(), 1);
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_tool_call_preserves_completed_task_result_source() {
        let cx = Cx::for_testing();
        let raw_result = r#"{"resultType":"task","taskId":"task-escaped","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{"structuredContent":{"z":1.20e+4,"message":"line\nquoted\" value"},"content":[]}}"#;
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute_task_tool_call(&cx, task_tool_call_request(72))
            .expect("final tools/call commits before source-aware Task ingress");
        for rendered in [format!("{execution:?}"), format!("{execution:#?}")] {
            assert!(rendered.contains("generation"));
            assert!(!rendered.contains("long-running-tool"));
        }

        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":72,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("the complete Tasks JSON-RPC frame is admitted with exact result bytes");
        executor
            .drive_frame(&cx, frame)
            .expect("the executor routes the Tasks result from admitted raw frame source");
        let created = executor
            .wait_task_tool_call(&cx, &mut execution)
            .expect("the public Tasks path decodes from the admitted source");
        let Task::Completed { result, .. } = created.task else {
            panic!("the completed Task branch must reach the public result");
        };
        let expected_nested_result =
            r#"{"structuredContent":{"z":1.20e+4,"message":"line\nquoted\" value"},"content":[]}"#;
        assert_eq!(
            serde_json::to_string(&result).expect("completed Task result re-emits"),
            expected_nested_result,
            "escaped strings, member order, and numeric spelling survive the public Tasks path"
        );
    }

    #[cfg(not(feature = "tasks"))]
    #[test]
    fn feature_off_executor_retains_final_raw_result_source_without_tasks_symbols() {
        let cx = Cx::for_testing();
        let raw_result =
            r#"{"resultType":"complete","content":[],"isError":false,"opaque":{"z":1.20e+4}}"#;
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new(std::iter::empty()),
            ResultPeerEra::Modern,
        );
        let mut execution = executor
            .execute(&cx, request(73))
            .expect("feature-off core request commits before frame ingress");
        let frame = ReceivedTransportFrame::admit(
            format!(r#"{{"jsonrpc":"2.0","id":73,"result":{raw_result}}}"#)
                .into_bytes()
                .into_boxed_slice(),
        )
        .expect("feature-off final JSON-RPC frame is admitted");

        executor
            .drive_frame(&cx, frame)
            .expect("feature-off executor routes an ordinary final result");
        let (_response, result_source) = executor
            .wait_with_raw_result(&cx, &mut execution)
            .expect("feature-off raw result source remains available");
        assert_eq!(result_source.as_deref(), Some(raw_result));
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_subscription_lifecycle_positive() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").expect("bounded task id");
        let executor = RequestExecutor::with_source_frame_receiver(
            ScriptedTransport::with_source_frames([
                Ok(source_frame(response(
                    72,
                    serde_json::json!({
                        "resultType": "task",
                        "taskId": task_id,
                        "status": "working",
                        "createdAt": "2026-07-28T12:00:00.000Z",
                        "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
                        "ttlMs": null,
                    }),
                ))),
                Ok(source_frame(tasks_subscription_acknowledgement(
                    73, &task_id,
                ))),
                Ok(source_frame(tasks_status_notification(73, &task_id))),
                Ok(source_frame(response(
                    73,
                    serde_json::json!({
                        "resultType": "complete",
                        "_meta": {"io.modelcontextprotocol/subscriptionId": 73},
                    }),
                ))),
            ]),
            ResultPeerEra::Modern,
            Some(receive_scripted_source_frame),
        );
        let mut task_execution = executor
            .execute_task_tool_call(&cx, task_tool_call_request(72))
            .expect("final tools/call commits before the peer creates its Task");
        let created = executor
            .wait_task_tool_call(&cx, &mut task_execution)
            .expect("final tools/call returns the typed durable Task handle");
        assert_eq!(created.task.base().task_id, task_id);
        let mut subscription = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .expect("final Tasks subscription commits after exact local admission");

        let (accepted_filter, notifications) = executor
            .wait_tasks_subscription(&cx, &mut subscription)
            .expect("acknowledged exact Tasks stream terminates through its owner");
        assert_eq!(
            task_subscription_ids(&accepted_filter).expect("accepted filter remains typed"),
            Some(vec![task_id.clone()]),
        );
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0].params.task.base().task_id, task_id);
        assert!(executor.state.borrow().task_subscriptions.is_empty());
        assert_eq!(executor.pending_records().len(), 0);
        assert_eq!(executor.state.borrow().transport.sent.len(), 2);
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(executor.take_cancellation_events().len(), 0);
    }

    #[cfg(feature = "tasks")]
    fn queued_task_listener<T: Transport>(
        executor: &RequestExecutor<T>,
        cx: &Cx,
        task_id: &TaskId,
    ) -> RequestExecution<T> {
        let listener = executor
            .execute_tasks_subscription(cx, tasks_subscription_request(73, task_id))
            .unwrap();
        for message in [
            tasks_subscription_acknowledgement(73, task_id),
            tasks_status_notification(73, task_id),
        ] {
            executor.drive_frame(cx, source_frame(message)).unwrap();
        }
        listener
    }

    #[cfg(feature = "tasks")]
    fn task_listener_completion(id: i64, subscription_id: i64) -> JsonRpcMessage {
        response(
            id,
            serde_json::json!({
                "resultType": "complete",
                "_meta": {"io.modelcontextprotocol/subscriptionId": subscription_id},
            }),
        )
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn acknowledged_task_teardown_drains_only_peer_events_and_releases_reservations() {
        use StdioTaskSubscriptionEvent::{Acknowledged, Notification, Terminal};
        use send_admission::{assert_cancellation, assert_memory_empty, assert_request, take_queued};

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for local in [false, true] {
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut listener = queued_task_listener(&executor, &cx, &task_id);
            assert_request(
                take_queued(&mut peer, &cx),
                tasks_subscription_request(73, &task_id),
            );
            let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
            let first = bytes.load(Ordering::Acquire);
            assert!(first > 0);
            let source = completed_task_notification_source(73, &task_id, 1024);
            executor
                .drive_frame(&cx, task_notification_frame(&source))
                .unwrap();
            let total = first + source.len();
            assert_eq!(bytes.load(Ordering::Acquire), total);
            if local {
                executor.cancel(&cx, &mut listener).unwrap();
                assert_cancellation(&mut peer, &cx, 73);
                assert_eq!(bytes.load(Ordering::Acquire), 0);
            }
            let teardown = JsonRpcRequest::notification(
                "notifications/cancelled",
                Some(serde_json::json!({
                    "requestId": 73.0,
                    "_meta": {"io.modelcontextprotocol/subscriptionId": 73}
                })),
            );
            for message in [
                JsonRpcMessage::Request(teardown),
                task_listener_completion(73, 73),
            ] {
                executor.drive_frame(&cx, source_frame(message)).unwrap();
            }
            assert_memory_empty(&mut peer, &cx);
            let reason = if local {
                ExecutionTerminalReason::CallerCancelled
            } else {
                ExecutionTerminalReason::PeerSubscriptionTeardown
            };
            assert_eq!(listener.terminal_reason(), Some(reason));
            assert_eq!(
                executor.take_cancellation_events(),
                vec![CancellationRequested {
                    request_id: RequestId::Number(73),
                    reason,
                }]
            );
            executor.fail_connection(McpError::internal_error("peer went away"));
            let mut next = || executor.try_take_task_subscription_event(&mut listener);
            if local {
                assert_eq!(next().unwrap_err().code, McpErrorCode::RequestCancelled);
            } else {
                assert!(matches!(next(), Ok(Some(Acknowledged(_)))));
                assert_eq!(bytes.load(Ordering::Acquire), total);
                assert!(matches!(
                    next(),
                    Ok(Some(Notification(event))) if matches!(event.params.task, Task::Working(_))
                ));
                assert_eq!(bytes.load(Ordering::Acquire), source.len());
                assert!(matches!(
                    next(),
                    Ok(Some(Notification(event)))
                        if matches!(event.params.task, Task::Completed { .. })
                ));
                assert_eq!(bytes.load(Ordering::Acquire), 0);
                assert!(matches!(next(), Ok(Some(Terminal))));
            }
            assert_eq!(next().unwrap_err().code, McpErrorCode::InvalidRequest);
            assert!(listener.is_completed());
            assert_eq!(bytes.load(Ordering::Acquire), 0);
            assert!(executor.terminal_records().is_empty());
            assert!(executor.state.borrow().task_subscriptions.is_empty());
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn peer_task_teardown_retention_ends_on_drop_expiry_or_raw_consumption() {
        #[derive(Debug)]
        enum Cleanup {
            Drop,
            Expiry,
            Raw,
        }

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for mode in [Cleanup::Drop, Cleanup::Expiry, Cleanup::Raw] {
            let (transport, _peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut listener = queued_task_listener(&executor, &cx, &task_id);
            let key = (RequestId::Number(73), listener.generation());
            let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
            let retained = bytes.load(Ordering::Acquire);
            assert!(retained > 0);
            executor
                .accept_subscription_teardown(&cx, &mut listener)
                .unwrap();
            assert_eq!(bytes.load(Ordering::Acquire), retained);
            match mode {
                Cleanup::Drop => drop(listener),
                Cleanup::Expiry => {
                    {
                        let mut state = executor.state.borrow_mut();
                        state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
                    }
                    let error = executor
                        .try_take_task_subscription_event(&mut listener)
                        .unwrap_err();
                    assert!(error.message.contains("terminal result expired"));
                }
                Cleanup::Raw => {
                    let error = executor
                        .try_take_tasks_subscription_terminal(&mut listener)
                        .unwrap_err();
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                    assert!(listener.is_completed());
                }
            }
            assert_eq!(bytes.load(Ordering::Acquire), 0, "{mode:?}");
            let state = executor.state.borrow();
            assert!(state.task_subscriptions.is_empty());
            assert!(state.terminal_records.is_empty());
            assert!(state.completed.is_empty());
            assert!(state.terminal_retention.is_empty());
            let correlation = key.0.correlation_key().unwrap();
            assert!(state.tombstones.contains_key(&correlation));
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn incremental_task_delivery_keeps_unread_bytes_charged_and_preserves_fifo() {
        use StdioTaskSubscriptionEvent::{Acknowledged, Notification, Terminal};

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let (transport, _peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let mut listener = queued_task_listener(&executor, &cx, &task_id);
        let key = (RequestId::Number(73), listener.generation());
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        let first = bytes.load(Ordering::Acquire);
        assert!(first > 0);
        let source = completed_task_notification_source(73, &task_id, 1024);
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        executor
            .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
            .unwrap();
        executor.fail_connection(McpError::internal_error("peer went away"));

        let mut next = || {
            executor
                .try_take_task_subscription_event(&mut listener)
                .unwrap()
                .unwrap()
        };
        let Acknowledged(filter) = next() else {
            panic!("the acknowledgement must precede both updates");
        };
        assert_eq!(task_subscription_ids(&filter).unwrap(), Some(vec![task_id]));
        assert_eq!(bytes.load(Ordering::Acquire), first + source.len());
        assert!(matches!(
            next(),
            Notification(event) if matches!(event.params.task, Task::Working(_))
        ));
        assert_eq!(bytes.load(Ordering::Acquire), source.len());
        {
            let state = executor.state.borrow();
            let queue = &state.task_subscriptions[&key];
            assert_eq!(queue.notifications.len(), 1);
            assert_eq!(queue.retained_bytes, source.len());
        }
        let Notification(event) = next() else {
            panic!("the second queued status must precede the terminal response");
        };
        let Task::Completed { result, .. } = event.params.task else {
            panic!("the second update must carry the exact completed result");
        };
        assert!(serde_json::to_string(&result).unwrap().contains("1.2300e+4"));
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        assert!(matches!(next(), Terminal));
        assert!(listener.is_completed());
        assert!(executor.state.borrow().task_subscriptions.is_empty());
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn incremental_task_delivery_releases_only_one_slot_and_honors_failures() {
        use StdioTaskSubscriptionEvent::{Acknowledged, Notification, Terminal};
        use send_admission::{assert_cancellation, assert_memory_empty, assert_request, take_queued};

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for overflow in [false, true] {
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut listener = queued_task_listener(&executor, &cx, &task_id);
            assert_request(
                take_queued(&mut peer, &cx),
                tasks_subscription_request(73, &task_id),
            );
            let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
            let one = bytes.load(Ordering::Acquire);
            let limit = MAX_TASK_SUBSCRIPTION_QUEUED_EVENTS;
            let event = || source_frame(tasks_status_notification(73, &task_id));
            for _ in 1..limit {
                executor.drive_frame(&cx, event()).unwrap();
            }
            let mut next = || executor.try_take_task_subscription_event(&mut listener);
            assert!(matches!(next().unwrap(), Some(Acknowledged(_))));
            assert_eq!(bytes.load(Ordering::Acquire), one * limit);
            assert!(matches!(next().unwrap(), Some(Notification(_))));
            assert_eq!(bytes.load(Ordering::Acquire), one * (limit - 1));
            executor.drive_frame(&cx, event()).unwrap();
            assert_eq!(bytes.load(Ordering::Acquire), one * limit);
            if overflow {
                executor.drive_frame(&cx, event()).unwrap();
                assert_eq!(bytes.load(Ordering::Acquire), 0);
                let error = next().unwrap_err();
                assert_eq!(error.code, McpErrorCode::InternalError);
                assert_eq!(error.message, "Tasks subscription event queue is full");
                assert_cancellation(&mut peer, &cx, 73);
            } else {
                let events = executor
                    .take_tasks_subscription_notifications(&listener)
                    .unwrap();
                assert_eq!(events.len(), limit);
                assert_eq!(bytes.load(Ordering::Acquire), 0);
                assert!(
                    executor
                        .try_take_task_subscription_event(&mut listener)
                        .unwrap()
                        .is_none()
                );
                executor
                    .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
                    .unwrap();
                assert!(matches!(
                    executor.try_take_task_subscription_event(&mut listener),
                    Ok(Some(Terminal))
                ));
            }
            assert!(listener.is_completed());
            assert!(executor.terminal_error().is_none());
            assert_memory_empty(&mut peer, &cx);
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn incremental_task_delivery_respects_generation_expiry_and_foreign_owners() {
        use StdioTaskSubscriptionEvent::{Acknowledged, Notification};

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let other_id = TaskId::parse("task-74").unwrap();
        let (transport, _peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let (other_transport, _other_peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let other = RequestExecutor::with_protocol_era(other_transport, ProtocolEra::Modern2026);
        let mut listener = queued_task_listener(&executor, &cx, &task_id);
        let mut foreign = queued_task_listener(&other, &cx, &other_id);
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        let retained = bytes.load(Ordering::Acquire);
        assert!(retained > 0);
        assert_eq!(listener.generation(), foreign.generation());
        let error = other
            .try_take_task_subscription_event(&mut listener)
            .unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidParams);
        for (owner, handle, expected) in [
            (&executor, &mut listener, &task_id),
            (&other, &mut foreign, &other_id),
        ] {
            let ack = owner.try_take_task_subscription_event(handle).unwrap();
            let Some(Acknowledged(filter)) = ack else {
                panic!("a foreign read must preserve each owner's acknowledgement");
            };
            let ids = task_subscription_ids(&filter).unwrap().unwrap();
            assert_eq!(ids.as_slice(), std::slice::from_ref(expected));
        }
        assert_eq!(bytes.load(Ordering::Acquire), retained);
        executor
            .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
            .unwrap();
        let key = (RequestId::Number(73), listener.generation());
        let correlation = key.0.correlation_key().unwrap();
        {
            let mut state = executor.state.borrow_mut();
            state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
        }
        let expired = executor
            .try_take_task_subscription_event(&mut listener)
            .unwrap_err();
        assert_eq!(expired.code, McpErrorCode::InternalError);
        assert!(expired.message.contains("terminal result expired"));
        assert_eq!(bytes.load(Ordering::Acquire), 0);

        executor
            .state
            .borrow_mut()
            .tombstones
            .get_mut(&correlation)
            .unwrap()
            .expires_at = Instant::now();
        let mut replacement = queued_task_listener(&executor, &cx, &other_id);
        assert_ne!(listener.generation(), replacement.generation());
        let stale = executor
            .try_take_task_subscription_event(&mut listener)
            .unwrap_err();
        assert_eq!(stale.message, expired.message);
        drop(listener);
        assert!(matches!(
            executor.try_take_task_subscription_event(&mut replacement),
            Ok(Some(Acknowledged(_)))
        ));
        let update = executor.try_take_task_subscription_event(&mut replacement);
        assert!(matches!(
            update,
            Ok(Some(Notification(event))) if event.params.task.base().task_id == other_id
        ));
        assert_eq!(bytes.load(Ordering::Acquire), 0);
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn task_subscription_reads_respect_terminal_expiry_without_maintenance() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for expired in [false, true] {
            for filter_first in [false, true] {
                let (transport, _peer) =
                    fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let mut listener = queued_task_listener(&executor, &cx, &task_id);
                executor
                    .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
                    .unwrap();
                let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
                let retained = bytes.load(Ordering::Acquire);
                assert!(retained > 0);
                let key = (listener.request_id().clone(), listener.generation());
                if expired {
                    let mut state = executor.state.borrow_mut();
                    state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
                }
                let filter = || executor.tasks_subscription_acknowledgement(&listener);
                let drain = || executor.take_tasks_subscription_notifications(&listener);
                let (ack, updates) = if filter_first {
                    let ack = filter();
                    let expected = if expired { 0 } else { retained };
                    assert_eq!(bytes.load(Ordering::Acquire), expected);
                    (ack, drain())
                } else {
                    let updates = drain();
                    assert_eq!(bytes.load(Ordering::Acquire), 0);
                    (filter(), updates)
                };
                assert_eq!(bytes.load(Ordering::Acquire), 0);
                let terminal = executor.try_take_tasks_subscription_terminal(&mut listener);
                if expired {
                    for error in [ack.unwrap_err(), updates.unwrap_err()] {
                        assert_eq!(error.code, McpErrorCode::InvalidRequest);
                        assert_eq!(error.message, "Tasks subscription is no longer active");
                    }
                    let error = terminal.unwrap_err();
                    assert!(error.message.contains("terminal result expired"));
                } else {
                    let accepted = ack.unwrap().unwrap();
                    assert_eq!(terminal.unwrap(), Some(accepted));
                    let updates = updates.unwrap();
                    assert_eq!(updates.len(), 1);
                    assert_eq!(updates[0].params.task.base().task_id, task_id);
                }
            }
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn completed_task_listener_survives_sibling_disconnect_and_releases_events() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for completed in [false, true] {
            for incremental in [false, true] {
                let (transport, _peer) =
                    fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
                let executor =
                    RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
                let mut listener = queued_task_listener(&executor, &cx, &task_id);
                let mut sibling = executor.execute(&cx, request(74)).unwrap();
                let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
                let retained = bytes.load(Ordering::Acquire);
                assert!(retained > 0);
                if completed {
                    executor
                        .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
                        .unwrap();
                }
                executor.fail_connection(McpError::internal_error("peer went away"));
                let failure = executor.try_take_response(&mut sibling).unwrap_err();
                assert_eq!(failure.message, "peer went away");
                let expected = if completed { retained } else { 0 };
                assert_eq!(bytes.load(Ordering::Acquire), expected);

                let result = if incremental {
                    let events = executor.take_tasks_subscription_notifications(&listener);
                    assert_eq!(events.is_ok(), completed);
                    executor
                        .try_take_tasks_subscription_terminal(&mut listener)
                        .map(|filter| (filter.unwrap(), events.unwrap()))
                } else {
                    executor.wait_tasks_subscription(&cx, &mut listener)
                };
                if completed {
                    let (filter, events) = result.unwrap();
                    assert_eq!(
                        task_subscription_ids(&filter).unwrap(),
                        Some(vec![task_id.clone()])
                    );
                    assert_eq!(events.len(), 1);
                    assert_eq!(events[0].params.task.base().task_id, task_id);
                } else {
                    assert_eq!(result.unwrap_err().message, "peer went away");
                }
                assert_eq!(bytes.load(Ordering::Acquire), 0);
                assert!(listener.is_completed());
                assert!(executor.terminal_records().is_empty());
                assert!(executor.state.borrow().task_subscriptions.is_empty());
            }
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn task_listener_retry_preserves_unconsumed_state_and_generic_take_releases_it() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for (generic, subscription_id) in [(false, 73), (false, 74), (true, 73)] {
            let (transport, _peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut listener = queued_task_listener(&executor, &cx, &task_id);
            let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
            let retained = bytes.load(Ordering::Acquire);
            assert!(retained > 0);
            // A second reader is refused while external ingress owns this connection.
            let error = executor
                .wait_tasks_subscription(&cx, &mut listener)
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert_eq!(
                error.message,
                "Client request executor is driven by external admitted frames"
            );
            assert!(!listener.is_completed());
            assert_eq!(bytes.load(Ordering::Acquire), retained);
            let filter = executor
                .tasks_subscription_acknowledgement(&listener)
                .unwrap()
                .unwrap();
            assert_eq!(
                task_subscription_ids(&filter).unwrap(),
                Some(vec![task_id.clone()])
            );
            let completion = task_listener_completion(73, subscription_id);
            executor.drive_frame(&cx, source_frame(completion)).unwrap();
            if generic {
                let response = executor.try_take_response(&mut listener).unwrap().unwrap();
                assert_eq!(response.id, Some(RequestId::Number(73)));
            } else if subscription_id != 73 {
                let error = executor
                    .wait_tasks_subscription(&cx, &mut listener)
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert!(error.message.contains("matching subscriptions/listen"));
            } else {
                let (accepted, events) = executor
                    .wait_tasks_subscription(&cx, &mut listener)
                    .unwrap();
                assert_eq!(accepted, filter);
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].params.task.base().task_id, task_id);
            }
            assert_eq!(bytes.load(Ordering::Acquire), 0);
            assert!(executor.state.borrow().task_subscriptions.is_empty());
            assert!(listener.is_completed());
            assert!(executor.try_take_response(&mut listener).is_err());
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn failed_task_result_admission_releases_events_before_the_wait() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for matching in [true, false] {
            let (transport, _peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut listener = queued_task_listener(&executor, &cx, &task_id);
            let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
            let retained = bytes.load(Ordering::Acquire);
            assert!(retained > 0);
            let JsonRpcMessage::Response(reply) = task_listener_completion(73, 73) else {
                unreachable!();
            };
            let source = if matching {
                serde_json::to_string(reply.result.as_ref().unwrap()).unwrap()
            } else {
                "{}".to_owned()
            };
            executor
                .route_response_with_raw_result(&cx, reply, Some(source))
                .unwrap();
            let expected = if matching { retained } else { 0 };
            assert_eq!(bytes.load(Ordering::Acquire), expected);
            let result = executor.wait_tasks_subscription(&cx, &mut listener);
            if matching {
                let (_, events) = result.unwrap();
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].params.task.base().task_id, task_id);
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert_eq!(
                    error.message,
                    "Peer final result source differs from its typed response"
                );
            }
            assert_eq!(bytes.load(Ordering::Acquire), 0);
            assert!(executor.terminal_error().is_none());
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn contended_completed_task_drop_releases_event_bytes() {
        use send_admission::{assert_memory_empty, assert_request, take_queued};

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for expired in [false, true] {
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let listener = queued_task_listener(&executor, &cx, &task_id);
            assert_request(
                take_queued(&mut peer, &cx),
                tasks_subscription_request(73, &task_id),
            );
            executor
                .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
                .unwrap();
            let mut state = executor.state.borrow_mut();
            let bytes = Arc::clone(&state.task_subscription_bytes);
            assert!(bytes.load(Ordering::Acquire) > 0);
            if expired {
                let key = (RequestId::Number(73), listener.generation());
                state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
            } else {
                drop(listener);
            }
            drop(state);
            assert!(executor.terminal_records().is_empty());
            assert_eq!(bytes.load(Ordering::Acquire), 0);
            assert!(executor.state.borrow().task_subscriptions.is_empty());
            let retired = executor
                .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
                .unwrap_err();
            assert_eq!(retired.message, "Tombstoned request ID cannot be reused");
            assert!(executor.take_cancellation_events().is_empty());
            assert_memory_empty(&mut peer, &cx);
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn task_listener_registration_rejects_invalid_admission_without_publication() {
        use send_admission::{assert_memory_empty, assert_request, take_queued};

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let (transport, mut peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let valid = tasks_subscription_request(73, &task_id);
        let mut invalid = valid.clone();
        invalid.params.as_mut().unwrap()["notifications"] = serde_json::json!({});
        let error = executor.execute_tasks_subscription(&cx, invalid).unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidParams);
        assert!(executor.pending_records().is_empty());
        assert!(executor.state.borrow().task_subscriptions.is_empty());
        assert_memory_empty(&mut peer, &cx);

        // Even a valid filter must stay unpublished if the peer queue is full.
        let marker = || JsonRpcRequest::notification("example/changed", None);
        for _ in 0..2 {
            executor.send_notification(&cx, marker()).unwrap();
        }
        let refused = executor
            .execute_tasks_subscription(&cx, valid.clone())
            .unwrap_err();
        assert!(refused.message.contains("memory transport queue is full"));
        assert!(executor.pending_records().is_empty());
        assert!(executor.state.borrow().task_subscriptions.is_empty());
        assert_eq!(executor.state.borrow().next_generation, 0);
        for _ in 0..2 {
            assert_request(take_queued(&mut peer, &cx), marker());
        }
        assert_memory_empty(&mut peer, &cx);

        let mut listener = executor
            .execute_tasks_subscription(&cx, valid.clone())
            .unwrap();
        assert_request(take_queued(&mut peer, &cx), valid);
        let other = TaskId::parse("task-other").unwrap();
        let duplicate = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &other))
            .unwrap_err();
        assert_eq!(duplicate.message, "Duplicate in-flight request ID");
        assert_memory_empty(&mut peer, &cx);
        assert_eq!(executor.state.borrow().task_subscriptions.len(), 1);
        // Also exercise the typed transport path without a retained result source.
        peer.send(&cx, &tasks_subscription_acknowledgement(73, &task_id))
            .unwrap();
        peer.send(&cx, &task_listener_completion(73, 73)).unwrap();
        let (filter, events) = executor
            .wait_tasks_subscription(&cx, &mut listener)
            .unwrap();
        assert_eq!(task_subscription_ids(&filter).unwrap(), Some(vec![task_id]));
        assert!(events.is_empty());
        assert!(executor.state.borrow().task_subscriptions.is_empty());
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_large_subscription_result_releases_bytes_on_consumption_terminal_and_drop() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-large").unwrap();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([]),
            ResultPeerEra::Modern,
        );
        let mut subscription = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .unwrap();
        executor
            .drive_frame(
                &cx,
                source_frame(tasks_subscription_acknowledgement(73, &task_id)),
            )
            .unwrap();
        let source = completed_task_notification_source(73, &task_id, 1024 * 1024);
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        assert_eq!(bytes.load(Ordering::Acquire), source.len());
        let notifications = executor
            .take_tasks_subscription_notifications(&subscription)
            .unwrap();
        assert_eq!(notifications.len(), 1);
        let Task::Completed { result, .. } = &notifications[0].params.task else {
            panic!("a completed result larger than 256 KiB must reach the caller");
        };
        let result = serde_json::to_string(result).unwrap();
        assert!(result.contains(&"x".repeat(1024 * 1024)));
        assert!(
            result.ends_with(r#"],"x-exact":1.2300e+4,"x-large":123456789012345678901234567890}"#)
        );
        assert_eq!(
            bytes.load(Ordering::Acquire),
            0,
            "returned data is now caller-owned"
        );

        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        executor
            .drive_frame(
                &cx,
                source_frame(response(
                    73,
                    serde_json::json!({
                        "resultType": "complete",
                        "_meta": {"io.modelcontextprotocol/subscriptionId": 73},
                    }),
                )),
            )
            .unwrap();
        assert_eq!(bytes.load(Ordering::Acquire), source.len());
        let (_, final_notifications) = executor
            .wait_tasks_subscription(&cx, &mut subscription)
            .unwrap();
        assert_eq!(final_notifications.len(), 1);
        assert_eq!(bytes.load(Ordering::Acquire), 0);

        let dropped = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(74, &task_id))
            .unwrap();
        executor
            .drive_frame(
                &cx,
                source_frame(tasks_subscription_acknowledgement(74, &task_id)),
            )
            .unwrap();
        let source = completed_task_notification_source(74, &task_id, 1024 * 1024);
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        assert_eq!(bytes.load(Ordering::Acquire), source.len());
        drop(dropped);
        assert_eq!(
            bytes.load(Ordering::Acquire),
            0,
            "dropping a listener releases retained data immediately"
        );
        assert!(executor.state.borrow().task_subscriptions.is_empty());
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_subscription_byte_overflow_retires_only_owner_and_suppresses_late_events() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-large").unwrap();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([]),
            ResultPeerEra::Modern,
        );
        let mut slow = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .unwrap();
        let mut sibling = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(74, &task_id))
            .unwrap();
        let mut ordinary = executor.execute(&cx, request(75)).unwrap();
        for id in [73, 74] {
            executor
                .drive_frame(
                    &cx,
                    source_frame(tasks_subscription_acknowledgement(id, &task_id)),
                )
                .unwrap();
        }
        let source = completed_task_notification_source(73, &task_id, 2 * 1024 * 1024);
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        for _ in 0..4 {
            executor
                .drive_frame(&cx, task_notification_frame(&source))
                .unwrap();
        }
        assert_eq!(bytes.load(Ordering::Acquire), 4 * source.len());
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .expect("one full subscription must not fail the connection driver");
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        assert_eq!(executor.pending_records().len(), 2);
        assert_eq!(
            executor
                .try_take_tasks_subscription_terminal(&mut slow)
                .unwrap_err()
                .message,
            "Tasks subscription event queue is full"
        );
        let late: JsonRpcRequest = serde_json::from_str(&source).unwrap();
        assert!(executor.owns_task_subscription_notification(&late));
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        assert!(
            executor.take_notifications().is_empty(),
            "retired data must not enter the generic queue"
        );

        executor
            .drive_frame(&cx, source_frame(tasks_status_notification(74, &task_id)))
            .unwrap();
        assert_eq!(
            executor
                .take_tasks_subscription_notifications(&sibling)
                .unwrap()
                .len(),
            1
        );
        executor.cancel(&cx, &mut sibling).unwrap();
        assert!(executor.state.borrow().task_subscriptions.is_empty());
        assert!(
            executor.owns_task_subscription_notification(&late),
            "retired owners remain recognized with no active Task listeners"
        );
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        assert!(executor.take_notifications().is_empty());
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        let owner_cancellations = executor.state.borrow().transport.sent.iter().filter(|message| {
            matches!(message, JsonRpcMessage::Request(request)
                if request.method == "notifications/cancelled"
                    && request.params.as_ref().and_then(|params| params.get("requestId")) == Some(&serde_json::json!(73)))
        }).count();
        assert_eq!(
            owner_cancellations, 1,
            "overflow and late events elect one cancellation"
        );
        executor
            .drive_frame(
                &cx,
                source_frame(response(75, serde_json::json!({"resultType": "complete"}))),
            )
            .unwrap();
        assert_eq!(
            executor.wait(&cx, &mut ordinary).unwrap().id,
            Some(RequestId::Number(75))
        );
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_subscription_aggregate_byte_limit_is_shared_and_reclaimable() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-shared").unwrap();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([]),
            ResultPeerEra::Modern,
        );
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        let mut subscriptions = Vec::new();
        let mut event_bytes = 0;
        for id in 100..108 {
            let subscription = executor
                .execute_tasks_subscription(&cx, tasks_subscription_request(id, &task_id))
                .unwrap();
            executor
                .drive_frame(
                    &cx,
                    source_frame(tasks_subscription_acknowledgement(id, &task_id)),
                )
                .unwrap();
            let source = completed_task_notification_source(id, &task_id, 2 * 1024 * 1024);
            event_bytes = source.len();
            for _ in 0..4 {
                executor
                    .drive_frame(&cx, task_notification_frame(&source))
                    .unwrap();
                assert!(bytes.load(Ordering::Acquire) <= MAX_TASK_SUBSCRIPTION_TOTAL_BYTES);
            }
            subscriptions.push(subscription);
        }
        assert_eq!(executor.pending_records().len(), 7);
        assert_eq!(
            bytes.load(Ordering::Acquire),
            7 * 4 * event_bytes,
            "aggregate exhaustion releases the offending stream without discarding its siblings"
        );
        assert_eq!(
            executor
                .try_take_tasks_subscription_terminal(&mut subscriptions[7])
                .unwrap_err()
                .message,
            "Tasks subscription event queue is full"
        );
        for subscription in subscriptions.iter().take(7) {
            assert_eq!(
                executor
                    .take_tasks_subscription_notifications(subscription)
                    .unwrap()
                    .len(),
                4
            );
        }
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        let source = completed_task_notification_source(100, &task_id, 2 * 1024 * 1024);
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        assert_eq!(bytes.load(Ordering::Acquire), source.len());
        executor.shutdown(&cx).unwrap();
        assert_eq!(
            bytes.load(Ordering::Acquire),
            0,
            "connection teardown releases all retained Task data"
        );
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_subscription_data_frame_bound_is_stricter_than_transport_admission() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-bounded").unwrap();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([]),
            ResultPeerEra::Modern,
        );
        let mut subscription = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .unwrap();
        let mut sibling = executor.execute(&cx, request(74)).unwrap();
        executor
            .drive_frame(
                &cx,
                source_frame(tasks_subscription_acknowledgement(73, &task_id)),
            )
            .unwrap();
        let mut source = completed_task_notification_source(73, &task_id, 1);
        source.extend(std::iter::repeat_n(
            ' ',
            MAX_TASK_SUBSCRIPTION_EVENT_BYTES - source.len(),
        ));
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .unwrap();
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        assert_eq!(
            bytes.load(Ordering::Acquire),
            MAX_TASK_SUBSCRIPTION_EVENT_BYTES
        );
        assert_eq!(
            executor
                .take_tasks_subscription_notifications(&subscription)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        source.push(' ');
        executor
            .drive_frame(&cx, task_notification_frame(&source))
            .expect("a transport-admitted but oversized data frame retires only its listener");
        assert_eq!(
            executor
                .try_take_tasks_subscription_terminal(&mut subscription)
                .unwrap_err()
                .message,
            "Tasks subscription event byte bound exceeded"
        );
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        assert_eq!(executor.pending_records().len(), 1);
        executor
            .drive_frame(
                &cx,
                source_frame(response(74, serde_json::json!({"resultType": "complete"}))),
            )
            .unwrap();
        assert_eq!(
            executor.wait(&cx, &mut sibling).unwrap().id,
            Some(RequestId::Number(74))
        );
    }

    #[cfg(feature = "tasks")]
    enum TaskNotificationSourceMutation {
        MalformedResult,
        ForeignOwner,
        WrongTask,
    }

    #[cfg(feature = "tasks")]
    fn assert_task_subscription_completed_source(mutation: Option<TaskNotificationSourceMutation>) {
        const RESULT: &str = r#"{"x-first":1.20e+4,"content":[],"x-zero":-0,"escaped\/key":"quoted \u0022 value","x-last":123456789012345678901234567890}"#;
        let source = format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/tasks","params":{{"_meta":{{"io.modelcontextprotocol/subscriptionId":73}},"taskId":"task-73","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{RESULT},"diagnostic":{{"opaque":true}}}}}}"#
        );
        let frame = |source: &str| {
            ReceivedTransportFrame::admit(source.as_bytes().to_vec().into_boxed_slice())
                .expect("the control is a bounded, valid JSON-RPC notification")
        };
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([]),
            ResultPeerEra::Modern,
        );
        let mut subscription = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .unwrap();
        executor
            .drive_frame(
                &cx,
                source_frame(tasks_subscription_acknowledgement(73, &task_id)),
            )
            .unwrap();
        let before_pending = executor.pending_records();
        let before_filter = serde_json::to_value(
            executor
                .tasks_subscription_acknowledgement(&subscription)
                .unwrap(),
        )
        .unwrap();

        if let Some(mutation) = mutation {
            let (changed, expected_error) = match mutation {
                TaskNotificationSourceMutation::MalformedResult => (
                    source.replace(r#""content":[]"#, r#""content":{}"#),
                    Some("Tasks subscription event is invalid"),
                ),
                TaskNotificationSourceMutation::ForeignOwner => (
                    source.replace(
                        r#""io.modelcontextprotocol/subscriptionId":73"#,
                        r#""io.modelcontextprotocol/subscriptionId":74"#,
                    ),
                    None,
                ),
                TaskNotificationSourceMutation::WrongTask => (
                    source.replace(r#""taskId":"task-73""#, r#""taskId":"task-74""#),
                    Some("Tasks subscription event taskId is outside the acknowledged filter"),
                ),
            };
            let routed = executor.drive_frame(&cx, frame(&changed));
            if let Some(message) = expected_error {
                let error = routed.expect_err("the invalid owned Task event must be refused");
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert_eq!(error.message, message);
                assert!(executor.take_notifications().is_empty());
            } else {
                routed.expect("an unowned event remains unrelated notification traffic");
                let unowned = executor.take_notifications();
                assert_eq!(unowned.len(), 1);
                assert_eq!(unowned[0].method, TASK_STATUS_NOTIFICATION);
                assert_eq!(
                    unowned[0].params.as_ref().unwrap()["_meta"][FINAL_SUBSCRIPTION_ID_META_KEY],
                    serde_json::json!(74)
                );
            }
            assert_eq!(
                executor.pending_records(),
                before_pending,
                "a rejected or foreign event must not renew the owned deadline"
            );
            assert_eq!(
                serde_json::to_value(
                    executor
                        .tasks_subscription_acknowledgement(&subscription)
                        .unwrap(),
                )
                .unwrap(),
                before_filter
            );
            assert!(
                executor
                    .take_tasks_subscription_notifications(&subscription)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(executor.state.borrow().transport.sent.len(), 1);
            assert!(executor.terminal_records().is_empty());
            assert!(executor.take_cancellation_events().is_empty());
            assert_eq!(
                executor
                    .state
                    .borrow()
                    .task_subscription_bytes
                    .load(Ordering::Acquire),
                0,
                "invalid or foreign events cannot retain a byte reservation"
            );
        }

        executor
            .drive_frame(&cx, frame(&source))
            .expect("the original matching event remains admissible after the control");
        let notifications = executor
            .take_tasks_subscription_notifications(&subscription)
            .unwrap();
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0].params.task.base().task_id, task_id);
        let Task::Completed { result, .. } = &notifications[0].params.task else {
            panic!("the owned event must retain its completed Task branch");
        };
        assert_eq!(
            serde_json::to_string(result).unwrap(),
            RESULT,
            "admitted frame source must retain result member order, escapes, and number lexemes"
        );
        assert_eq!(
            notifications[0].params.additional["diagnostic"],
            serde_json::json!({"opaque": true})
        );
        let after_pending = executor.pending_records();
        assert_eq!(after_pending.len(), 1);
        assert_eq!(
            after_pending[0].absolute_deadline,
            before_pending[0].absolute_deadline
        );
        assert_eq!(
            serde_json::to_value(
                executor
                    .tasks_subscription_acknowledgement(&subscription)
                    .unwrap(),
            )
            .unwrap(),
            before_filter
        );
        assert!(executor.take_notifications().is_empty());
        executor
            .drive_frame(
                &cx,
                source_frame(response(
                    73,
                    serde_json::json!({
                        "resultType": "complete",
                        "_meta": {"io.modelcontextprotocol/subscriptionId": 73},
                    }),
                )),
            )
            .unwrap();
        let accepted = executor
            .try_take_tasks_subscription_terminal(&mut subscription)
            .unwrap()
            .expect("the matching owner consumes its terminal response");
        assert_eq!(
            task_subscription_ids(&accepted).unwrap(),
            Some(vec![task_id])
        );
        assert!(executor.pending_records().is_empty());
        assert!(executor.state.borrow().task_subscriptions.is_empty());
        assert_eq!(executor.state.borrow().transport.sent.len(), 1);
        assert!(executor.terminal_records().is_empty());
        assert!(executor.take_cancellation_events().is_empty());
        assert!(cx.checkpoint().is_ok());
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_subscription_preserves_exact_completed_result_source() {
        assert_task_subscription_completed_source(None);
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_subscription_rejects_malformed_result_without_mutation() {
        assert_task_subscription_completed_source(Some(
            TaskNotificationSourceMutation::MalformedResult,
        ));
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_subscription_foreign_owner_preserves_owned_state() {
        assert_task_subscription_completed_source(Some(
            TaskNotificationSourceMutation::ForeignOwner,
        ));
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_subscription_wrong_task_preserves_owned_state() {
        assert_task_subscription_completed_source(Some(TaskNotificationSourceMutation::WrongTask));
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn tasks_acknowledgement_checks_the_entire_requested_subset_before_publication() {
        use send_admission::{assert_memory_empty, assert_request, take_queued};
        use serde_json::json;

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let (transport, mut peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let mut listen = tasks_subscription_request(73, &task_id);
        listen.params.as_mut().unwrap()["notifications"] = json!({
            "taskIds": ["task-73", "task-74"],
            "toolsListChanged": true,
            "resourceSubscriptions": ["file:///wanted", "file:///second"],
            "io.example/extra": {"version": 1}
        });
        let mut listener = executor
            .execute_tasks_subscription(&cx, listen.clone())
            .unwrap();
        assert_request(take_queued(&mut peer, &cx), listen);
        let accepted = json!({
            "taskIds": ["task-73", "task-73"],
            "toolsListChanged": true,
            "resourceSubscriptions": ["file:///wanted"],
            "io.example/extra": {"version": 1}
        });
        let acknowledge = |filter: &Value| {
            let ack = task_filter_acknowledgement(&json!(73), filter);
            executor.drive_frame(&cx, source_frame(JsonRpcMessage::Request(ack)))
        };
        let before = executor.pending_records();
        let bytes = Arc::clone(&executor.state.borrow().task_subscription_bytes);
        for (field, value) in [
            ("promptsListChanged", json!(true)),
            ("resourcesListChanged", json!(true)),
            ("toolsListChanged", json!(false)),
            ("resourceSubscriptions", json!(["file:///other"])),
            (
                "resourceSubscriptions",
                json!(["file:///wanted", "file:///wanted"]),
            ),
            ("io.example/extra", json!({"version": 2})),
            ("io.example/other", json!({"version": 1})),
            ("taskIds", json!(["task-73", "task-75"])),
        ] {
            let mut invalid = accepted.clone();
            invalid[field] = value;
            let error = acknowledge(&invalid).unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest, "{invalid}");
            assert_eq!(executor.pending_records(), before);
            assert!(
                executor
                    .tasks_subscription_acknowledgement(&listener)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(bytes.load(Ordering::Acquire), 0);
            assert!(executor.take_notifications().is_empty());
            assert_memory_empty(&mut peer, &cx);
        }
        acknowledge(&accepted).unwrap();
        let after = executor.pending_records();
        let duplicate = acknowledge(&accepted).unwrap_err();
        assert_eq!(duplicate.code, McpErrorCode::InvalidRequest);
        // A requested but omitted task must never enter the accepted queue.
        let omitted = TaskId::parse("task-74").unwrap();
        let frame = source_frame(tasks_status_notification(73, &omitted));
        let error = executor.drive_frame(&cx, frame).unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        assert!(executor.take_notifications().is_empty());
        assert_eq!(executor.pending_records(), after);
        for message in [
            tasks_status_notification(73, &task_id),
            task_listener_completion(73, 73),
        ] {
            executor.drive_frame(&cx, source_frame(message)).unwrap();
        }
        let (filter, updates) = executor.wait_tasks_subscription(&cx, &mut listener).unwrap();
        assert_eq!(serde_json::to_value(filter).unwrap(), accepted);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].params.task.base().task_id, task_id);
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        assert!(executor.pending_records().is_empty());
        assert_memory_empty(&mut peer, &cx);
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn tasks_subscription_selects_the_exact_owner_before_decoding_filters() {
        use send_admission::{assert_memory_empty, assert_request, take_queued};
        use serde_json::json;

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let (transport, mut peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let catalog = catalog_subscription_request(74);
        let mut sibling = executor
            .execute_subscription_with_retained_lifetime(
                &cx,
                catalog.clone(),
                SubscriptionTimeoutPolicy::default(),
                None,
                None,
            )
            .unwrap();
        assert_request(take_queued(&mut peer, &cx), catalog);
        let listen = tasks_subscription_request(73, &task_id);
        let mut listener = executor
            .execute_tasks_subscription(&cx, listen.clone())
            .unwrap();
        assert_request(take_queued(&mut peer, &cx), listen.clone());
        let before = executor.pending_records();
        let leave_for_peer = |ack: JsonRpcRequest| {
            assert!(!executor.owns_task_subscription_notification(&ack));
            let frame = source_frame(JsonRpcMessage::Request(ack.clone()));
            executor.drive_frame(&cx, frame).unwrap();
            let mut queued = executor.take_notifications();
            assert_eq!(queued.len(), 1);
            assert_request(JsonRpcMessage::Request(queued.remove(0)), ack);
            assert_eq!(executor.pending_records(), before);
        };
        let invalid = json!({"taskIds": ["task-73"], "toolsListChanged": "invalid"});
        leave_for_peer(task_filter_acknowledgement(&json!("73"), &invalid));
        let catalog_filter = json!({"toolsListChanged": true});
        leave_for_peer(task_filter_acknowledgement(&json!(74), &catalog_filter));

        // A document already in progress at write time predates this owner.
        executor.external_frame_written(&JsonRpcMessage::Request(listen), true);
        let matching = task_filter_acknowledgement(&json!(73), &invalid);
        leave_for_peer(matching.clone());
        assert!(executor.owns_task_subscription_notification(&matching));
        let frame = source_frame(JsonRpcMessage::Request(matching));
        let error = executor.drive_frame(&cx, frame).unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.pending_records(), before);
        assert!(
            executor
                .tasks_subscription_acknowledgement(&listener)
                .unwrap()
                .is_none()
        );

        let filter = json!({"taskIds": ["task-73"]});
        let ack = task_filter_acknowledgement(&json!(73.0), &filter);
        assert!(executor.owns_task_subscription_notification(&ack));
        let JsonRpcMessage::Request(mut status) = tasks_status_notification(73, &task_id) else {
            panic!("expected a Tasks notification");
        };
        status.params.as_mut().unwrap()["_meta"][FINAL_SUBSCRIPTION_ID_META_KEY] = json!(73.0);
        for message in [
            JsonRpcMessage::Request(ack),
            task_listener_completion(74, 74),
            JsonRpcMessage::Request(status),
            task_listener_completion(73, 73),
        ] {
            executor.drive_frame(&cx, source_frame(message)).unwrap();
        }
        let response = executor.try_take_response(&mut sibling).unwrap().unwrap();
        assert_eq!(response.id, Some(RequestId::Number(74)));
        let late_catalog = task_filter_acknowledgement(&json!(74), &catalog_filter);
        assert!(!executor.owns_task_subscription_notification(&late_catalog));
        let frame = source_frame(JsonRpcMessage::Request(late_catalog.clone()));
        executor.drive_frame(&cx, frame).unwrap();
        let mut queued = executor.take_notifications();
        assert_eq!(queued.len(), 1);
        assert_request(JsonRpcMessage::Request(queued.remove(0)), late_catalog);
        let (accepted, updates) = executor.wait_tasks_subscription(&cx, &mut listener).unwrap();
        assert_eq!(serde_json::to_value(accepted).unwrap(), filter);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].params.task.base().task_id, task_id);
        assert!(executor.take_notifications().is_empty());
        assert!(executor.pending_records().is_empty());
        assert_memory_empty(&mut peer, &cx);
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn tasks_acknowledgements_and_status_do_not_escape_retired_listeners() {
        use send_admission::{assert_cancellation, assert_memory_empty, assert_request, take_queued};
        use serde_json::json;

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let filter = json!({"taskIds": ["task-73"]});
        for cancelled in [false, true] {
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let listen = tasks_subscription_request(73, &task_id);
            let mut listener = executor
                .execute_tasks_subscription(&cx, listen.clone())
                .unwrap();
            assert_request(take_queued(&mut peer, &cx), listen.clone());
            if cancelled {
                executor.cancel(&cx, &mut listener).unwrap();
                assert_cancellation(&mut peer, &cx, 73);
                let error = executor
                    .try_take_tasks_subscription_terminal(&mut listener)
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
            } else {
                for message in [
                    tasks_subscription_acknowledgement(73, &task_id),
                    task_listener_completion(73, 73),
                ] {
                    executor.drive_frame(&cx, source_frame(message)).unwrap();
                }
                let (accepted, events) =
                    executor.wait_tasks_subscription(&cx, &mut listener).unwrap();
                assert_eq!(serde_json::to_value(accepted).unwrap(), filter);
                assert!(events.is_empty());
            }
            assert!(executor.state.borrow().task_subscriptions.is_empty());
            let mut ordinary = executor.execute(&cx, request(74)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(74));
            let reply = response(74, json!({"resultType": "complete", "content": []}));
            executor.drive_frame(&cx, source_frame(reply)).unwrap();
            let ordinary_reply = executor.try_take_response(&mut ordinary).unwrap().unwrap();
            assert_eq!(ordinary_reply.id, Some(RequestId::Number(74)));

            let check_routing = |message: JsonRpcMessage, retired: bool| {
                let JsonRpcMessage::Request(event) = message else {
                    panic!("expected a subscription notification");
                };
                assert_eq!(executor.owns_task_subscription_notification(&event), retired);
                let frame = source_frame(JsonRpcMessage::Request(event.clone()));
                executor.drive_frame(&cx, frame).unwrap();
                let mut queued = executor.take_notifications();
                if retired {
                    assert!(queued.is_empty());
                } else {
                    assert_eq!(queued.len(), 1);
                    assert_request(JsonRpcMessage::Request(queued.remove(0)), event);
                }
            };
            let alias = task_filter_acknowledgement(&json!(73.0), &filter);
            check_routing(JsonRpcMessage::Request(alias), true);
            check_routing(tasks_status_notification(73, &task_id), true);
            check_routing(tasks_subscription_acknowledgement(74, &task_id), false);
            check_routing(tasks_status_notification(74, &task_id), false);
            let key = RequestId::Number(73).correlation_key().unwrap();
            executor
                .state
                .borrow_mut()
                .tombstones
                .get_mut(&key)
                .unwrap()
                .expires_at = Instant::now();
            check_routing(tasks_subscription_acknowledgement(73, &task_id), false);
            check_routing(tasks_status_notification(73, &task_id), false);
            let mut next = queued_task_listener(&executor, &cx, &task_id);
            assert_ne!(next.generation(), listener.generation());
            assert_request(take_queued(&mut peer, &cx), listen);
            executor
                .drive_frame(&cx, source_frame(task_listener_completion(73, 73)))
                .unwrap();
            let (accepted, events) = executor.wait_tasks_subscription(&cx, &mut next).unwrap();
            assert_eq!(serde_json::to_value(accepted).unwrap(), filter);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].params.task.base().task_id, task_id);
            assert!(executor.pending_records().is_empty());
            assert!(executor.take_notifications().is_empty());
            assert_memory_empty(&mut peer, &cx);
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn modern_subscription_teardown_uses_the_committed_generation_and_wire_identity() {
        use send_admission::{assert_memory_empty, assert_request, take_queued};
        use serde_json::json;

        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        for tasks in [false, true] {
            let (transport, mut peer) =
                fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
            let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
            let mut sibling = executor.execute(&cx, request(74)).unwrap();
            assert_request(take_queued(&mut peer, &cx), request(74));
            let (listen, mut listener) = if tasks {
                let listen = tasks_subscription_request(73, &task_id);
                let owner = executor
                    .execute_tasks_subscription(&cx, listen.clone())
                    .unwrap();
                (listen, owner)
            } else {
                let listen = catalog_subscription_request(73);
                let owner = executor
                    .execute_subscription_with_retained_lifetime(
                        &cx,
                        listen.clone(),
                        SubscriptionTimeoutPolicy::default(),
                        None,
                        None,
                    )
                    .unwrap();
                (listen, owner)
            };
            assert_request(take_queued(&mut peer, &cx), listen.clone());
            let before = executor.pending_records();
            let deliver = |id: &Value, metadata: &Value, owned: bool| {
                let control = JsonRpcRequest::notification(
                    "notifications/cancelled",
                    Some(json!({
                        "requestId": id,
                        "_meta": {"io.modelcontextprotocol/subscriptionId": metadata}
                    })),
                );
                assert_eq!(executor.owns_modern_subscription_cancellation(&control), owned);
                let frame = source_frame(JsonRpcMessage::Request(control));
                executor.drive_frame(&cx, frame).unwrap();
            };
            executor.external_frame_written(&JsonRpcMessage::Request(listen), true);
            deliver(&json!(73.0), &json!(73), false);
            deliver(&json!("73"), &json!("73"), false);
            deliver(&json!(73.0), &json!(74), false);
            deliver(&json!(73.0), &Value::Null, false);
            deliver(&json!(74), &json!(74), false);
            assert_eq!(executor.pending_records(), before);
            assert!(executor.take_cancellation_events().is_empty());
            assert!(executor.terminal_records().is_empty());
            assert_memory_empty(&mut peer, &cx);

            deliver(&json!(73.0), &json!(73), true);
            deliver(&json!(73.0), &json!(73), false);
            let reason = ExecutionTerminalReason::PeerSubscriptionTeardown;
            assert_eq!(listener.terminal_reason(), Some(reason));
            assert_eq!(
                executor.take_cancellation_events(),
                vec![CancellationRequested {
                    request_id: RequestId::Number(73),
                    reason,
                }]
            );
            let error = executor.try_take_response(&mut listener).unwrap_err();
            assert_eq!(error.code, McpErrorCode::RequestCancelled);
            assert!(executor.take_notifications().is_empty());
            assert_memory_empty(&mut peer, &cx);
            let reply = response(74, json!({"resultType": "complete", "content": []}));
            executor.drive_frame(&cx, source_frame(reply)).unwrap();
            let response = executor.try_take_response(&mut sibling).unwrap().unwrap();
            assert_eq!(response.id, Some(RequestId::Number(74)));
            assert!(executor.pending_records().is_empty());
        }
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn task_subscription_renews_at_receipt_even_after_dispatch_delay() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let executor = RequestExecutor::with_protocol_era(
            ScriptedTransport::new(std::iter::empty()),
            ProtocolEra::Modern2026,
        );
        let owner = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .unwrap();
        let key = RequestId::Number(73).correlation_key().unwrap();
        let absolute = executor.pending_records()[0].absolute_deadline;
        let idle = SubscriptionTimeoutPolicy::default().idle_timeout();
        for event in [
            tasks_subscription_acknowledgement(73, &task_id),
            tasks_status_notification(73, &task_id),
        ] {
            let frame = source_frame(event);
            let deadline = Instant::now();
            executor
                .state
                .borrow_mut()
                .pending
                .get_mut(&key)
                .unwrap()
                .record
                .idle_deadline = deadline;
            let received_at = deadline - Duration::from_nanos(1);
            let failure = executor
                .drive_frame_observed(&cx, frame, Some(received_at))
                .unwrap();
            assert!(failure.is_none());
            let current = executor.pending_records().remove(0);
            assert_eq!(current.idle_deadline, received_at + idle);
            assert_eq!(current.absolute_deadline, absolute);
        }
        assert!(
            executor
                .tasks_subscription_acknowledgement(&owner)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            executor
                .take_tasks_subscription_notifications(&owner)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn stdio_task_subscription_activity_refreshes_only_idle_and_absolute_expiry_is_isolated() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").expect("bounded task ID");
        let executor = RequestExecutor::with_protocol_era(
            ScriptedTransport::new([
                Ok(tasks_subscription_acknowledgement(73, &task_id)),
                Ok(tasks_status_notification(73, &task_id)),
            ]),
            ProtocolEra::Modern2026,
        );
        let mut subscription = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &task_id))
            .expect("Tasks listener commits with subscription defaults");
        let initial = executor.pending_records().remove(0);
        assert_eq!(
            initial
                .absolute_deadline
                .duration_since(initial.idle_deadline),
            SubscriptionTimeoutPolicy::default().absolute_timeout()
                - SubscriptionTimeoutPolicy::default().idle_timeout(),
        );
        assert!(initial.idle_deadline > Instant::now() + Duration::from_mins(4));

        let mut sibling = executor
            .execute_with_timeout_policy(
                &cx,
                request(74),
                RequestTimeoutPolicy::from_application_timeout_ms(7_200_000).unwrap(),
            )
            .expect("independent ordinary request commits");
        let key = RequestId::Number(73).correlation_key().unwrap();
        for _ in 0..2 {
            let near_idle = Instant::now() + Duration::from_secs(1);
            executor
                .state
                .borrow_mut()
                .pending
                .get_mut(&key)
                .unwrap()
                .record
                .idle_deadline = near_idle;
            executor
                .drive(&cx)
                .expect("matching acknowledged activity is admitted");
            let state = executor.state.borrow();
            let pending = &state.pending[&key];
            assert!(pending.record.idle_deadline > near_idle);
            assert_eq!(pending.record.absolute_deadline, initial.absolute_deadline);
        }
        assert_eq!(
            executor
                .take_tasks_subscription_notifications(&subscription)
                .unwrap()
                .len(),
            1
        );
        assert!(
            executor
                .tasks_subscription_acknowledgement(&subscription)
                .unwrap()
                .is_some()
        );

        executor
            .poll_timeouts_at(&cx, initial.absolute_deadline)
            .unwrap();
        executor
            .poll_timeouts_at(&cx, initial.absolute_deadline)
            .unwrap();
        let cancellation_events = executor.take_cancellation_events();
        assert_eq!(cancellation_events.len(), 1);
        assert_eq!(
            cancellation_events[0].reason,
            ExecutionTerminalReason::AbsoluteTimeout
        );
        assert_eq!(executor.pending_records().len(), 1);
        assert_eq!(
            executor.pending_records()[0].request_id,
            RequestId::Number(74)
        );
        assert_eq!(executor.state.borrow().transport.sent.iter().filter(|message| {
            matches!(message, JsonRpcMessage::Request(request) if request.method == "notifications/cancelled")
        }).count(), 1);
        assert!(executor.try_take_response(&mut subscription).is_err());

        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(73),
                    serde_json::json!({"resultType":"complete"}),
                ),
                None,
            )
            .unwrap();
        assert!(executor.take_uncorrelated_responses().is_empty());
        executor
            .route_response_with_raw_result(
                &cx,
                JsonRpcResponse::success(
                    RequestId::Number(74),
                    serde_json::json!({"resultType":"complete"}),
                ),
                None,
            )
            .unwrap();
        assert!(executor.try_take_response(&mut sibling).unwrap().is_some());
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn stdio_task_subscription_foreign_activity_and_progress_do_not_extend_idle() {
        let cx = Cx::for_testing();
        let task_id = TaskId::parse("task-73").unwrap();
        let executor = RequestExecutor::with_protocol_era(
            ScriptedTransport::new([
                Ok(tasks_subscription_acknowledgement(73, &task_id)),
                Ok(tasks_status_notification(74, &task_id)),
                Ok(JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/progress",
                    Some(serde_json::json!({"progressToken":73,"progress":1})),
                ))),
            ]),
            ProtocolEra::Modern2026,
        );
        let mut request = tasks_subscription_request(73, &task_id);
        request.params.as_mut().unwrap()["_meta"]["progressToken"] = serde_json::json!(73);
        let mut subscription = executor.execute_tasks_subscription(&cx, request).unwrap();
        executor.drive(&cx).unwrap();
        let admitted = executor.pending_records();
        executor.drive(&cx).unwrap();
        assert_eq!(executor.pending_records(), admitted);
        executor.drive(&cx).unwrap();
        assert_eq!(executor.pending_records(), admitted);
        executor
            .poll_timeouts_at(&cx, admitted[0].idle_deadline)
            .unwrap();
        assert_eq!(
            executor.take_cancellation_events()[0].reason,
            ExecutionTerminalReason::IdleTimeout
        );
        assert!(executor.try_take_response(&mut subscription).is_err());
    }

    #[test]
    fn subscription_policy_rejects_an_ordinary_request_before_sending() {
        let cx = Cx::for_testing();
        let executor =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        assert!(
            executor
                .execute_subscription_with_retained_lifetime(
                    &cx,
                    request(73),
                    SubscriptionTimeoutPolicy::default(),
                    None,
                    None,
                )
                .is_err()
        );
        assert!(executor.pending_records().is_empty());
        assert!(executor.state.borrow().transport.sent.is_empty());
    }

    fn catalog_subscription_request(id: i64) -> JsonRpcRequest {
        JsonRpcRequest::new(
            SUBSCRIPTIONS_LISTEN,
            Some(serde_json::json!({
                "_meta": fastmcp_protocol::FinalRequestMeta::new(
                    fastmcp_protocol::ClientCapabilities::default()
                ),
                "notifications": {"toolsListChanged": true},
            })),
            id,
        )
    }

    #[test]
    fn subscription_queue_deadline_tracks_only_the_owned_receipt() {
        let cx = Cx::for_testing();
        let (transport, _peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(4);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let listen = |id| {
            executor
                .execute_subscription_with_retained_lifetime(
                    &cx,
                    catalog_subscription_request(id),
                    SubscriptionTimeoutPolicy::default(),
                    None,
                    None,
                )
                .unwrap()
        };
        let mut owner = listen(73);
        let mut sibling = listen(74);
        let mut stopped = listen(75);
        assert_eq!(owner.subscription_queue_deadline(), None);
        executor.accept_subscription_teardown(&cx, &mut owner).unwrap();
        let complete = response(
            74,
            serde_json::json!({
                "resultType": "complete",
                "_meta": {"io.modelcontextprotocol/subscriptionId": 74},
            }),
        );
        executor.drive_frame(&cx, source_frame(complete)).unwrap();
        executor.cancel(&cx, &mut stopped).unwrap();
        assert!(stopped.terminal_error().is_some());
        assert_eq!(stopped.subscription_queue_deadline(), None);

        let key = (RequestId::Number(73), owner.generation());
        let other = (RequestId::Number(74), sibling.generation());
        let expiry = executor.state.borrow().terminal_retention[&key].expires_at;
        let retained = executor.state.borrow().terminal_retention[&other].expires_at;
        assert_eq!(owner.subscription_queue_deadline(), Some(expiry));
        assert_eq!(sibling.subscription_queue_deadline(), Some(retained));
        {
            let mut state = executor.state.borrow_mut();
            state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
        }
        assert_eq!(owner.subscription_queue_deadline(), None);
        assert!(owner.terminal_reason().is_none());
        assert_eq!(sibling.subscription_queue_deadline(), Some(retained));
        let reply = executor.try_take_response(&mut sibling).unwrap().unwrap();
        assert_eq!(reply.id, Some(RequestId::Number(74)));
        assert_eq!(sibling.subscription_queue_deadline(), None);
    }

    #[test]
    fn catalog_delivery_rejects_expired_or_replaced_receipts() {
        let cx = Cx::for_testing();
        let (transport, _peer) =
            fastmcp_transport::memory::create_memory_transport_pair_with_capacity(2);
        let executor = RequestExecutor::with_protocol_era(transport, ProtocolEra::Modern2026);
        let listen = || {
            executor
                .execute_subscription_with_retained_lifetime(
                    &cx,
                    catalog_subscription_request(73),
                    SubscriptionTimeoutPolicy::default(),
                    None,
                    None,
                )
                .unwrap()
        };
        let mut old = listen();
        assert_eq!(old.subscription_event_status().unwrap(), None);
        #[cfg(unix)]
        assert!(old.subscription_can_restart());
        executor.accept_subscription_teardown(&cx, &mut old).unwrap();
        assert_eq!(
            old.subscription_event_status().unwrap(),
            Some(ExecutionTerminalReason::PeerSubscriptionTeardown)
        );
        let key = (RequestId::Number(73), old.generation());
        let correlation = key.0.correlation_key().unwrap();
        {
            let mut state = executor.state.borrow_mut();
            state.terminal_retention.get_mut(&key).unwrap().expires_at = Instant::now();
        }
        let expired = old.subscription_event_status().unwrap_err();
        assert!(expired.message.contains("terminal result expired"));
        #[cfg(unix)]
        assert!(!old.subscription_can_restart());
        assert!(executor.terminal_records().is_empty());
        executor
            .state
            .borrow_mut()
            .tombstones
            .get_mut(&correlation)
            .unwrap()
            .expires_at = Instant::now();
        let mut replacement = listen();
        assert_ne!(old.generation(), replacement.generation());
        let before = executor.pending_records();
        let stale = old.subscription_event_status().unwrap_err();
        assert_eq!(stale.message, expired.message);
        #[cfg(unix)]
        assert!(!old.subscription_can_restart());
        assert_eq!(executor.pending_records(), before);
        assert_eq!(replacement.subscription_event_status().unwrap(), None);
        let complete = response(
            73,
            serde_json::json!({
                "resultType": "complete",
                "_meta": {"io.modelcontextprotocol/subscriptionId": 73},
            }),
        );
        executor.drive_frame(&cx, source_frame(complete)).unwrap();
        assert!(old.subscription_event_status().is_err());
        drop(old);
        assert_eq!(
            replacement.subscription_event_status().unwrap(),
            Some(ExecutionTerminalReason::FinalResponse)
        );
        let reply = executor.try_take_response(&mut replacement).unwrap();
        assert_eq!(reply.unwrap().id, Some(RequestId::Number(73)));
        assert!(executor.terminal_records().is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn subscription_restoration_preserves_original_absolute_deadline_and_terminal() {
        let caller = Cx::for_testing();
        let cancellation = McpRequestCancellation::new();
        let policy =
            SubscriptionTimeoutPolicy::new(Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let original =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        let first = original
            .execute_subscription_with_retained_lifetime(
                &caller,
                catalog_subscription_request(71),
                policy,
                Some(&cancellation),
                None,
            )
            .unwrap();
        let lifetime = first.subscription_lifetime().unwrap();
        let replacement =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        let mut restored = replacement
            .execute_subscription_with_retained_lifetime(
                &lifetime.caller,
                catalog_subscription_request(72),
                policy,
                lifetime.request_cancellation.as_ref(),
                Some(lifetime.absolute_deadline),
            )
            .unwrap();
        assert_eq!(
            replacement.pending_records()[0].absolute_deadline,
            lifetime.absolute_deadline,
            "replacement send time cannot renew the first committed deadline"
        );
        // Accepted activity at N-1 resets idle only, and N elects the original
        // absolute bound. The next service turn cannot emit a second control.
        {
            let mut state = replacement.state.borrow_mut();
            let pending = state.pending.values_mut().next().unwrap();
            assert!(
                RequestExecutor::<ScriptedTransport>::record_subscription_activity_at(
                    pending,
                    lifetime.absolute_deadline - Duration::from_nanos(1),
                )
                .unwrap()
            );
        }
        replacement
            .poll_timeouts_at(
                &caller,
                lifetime.absolute_deadline - Duration::from_nanos(1),
            )
            .unwrap();
        assert_eq!(replacement.pending_records().len(), 1);
        replacement
            .poll_timeouts_at(&caller, lifetime.absolute_deadline)
            .unwrap();
        replacement
            .poll_timeouts_at(
                &caller,
                lifetime.absolute_deadline + Duration::from_nanos(1),
            )
            .unwrap();
        let events = replacement.take_cancellation_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason, ExecutionTerminalReason::AbsoluteTimeout);
        assert_eq!(
            replacement
                .try_take_response(&mut restored)
                .unwrap_err()
                .data,
            Some(serde_json::json!({"timeoutSource": "absolute"}))
        );
        assert!(replacement.pending_records().is_empty());
        assert_eq!(replacement.state.borrow().transport.sent.len(), 2);
    }

    #[test]
    #[cfg(unix)]
    fn subscription_restoration_refuses_expired_lifetime_without_sending() {
        let caller = Cx::for_testing();
        let cancellation = McpRequestCancellation::new();
        let executor =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        let before = executor.pending_records();
        let error = executor
            .execute_subscription_with_retained_lifetime(
                &caller,
                catalog_subscription_request(73),
                SubscriptionTimeoutPolicy::default(),
                Some(&cancellation),
                Some(Instant::now()),
            )
            .unwrap_err();
        assert_eq!(
            error.data,
            Some(serde_json::json!({"timeoutSource": "absolute"}))
        );
        assert_eq!(executor.pending_records(), before);
        assert!(executor.state.borrow().transport.sent.is_empty());
        assert_eq!(executor.state.borrow().next_generation, 0);
    }

    #[test]
    #[cfg(unix)]
    fn subscription_restoration_preserves_original_caller_clock() {
        use asupersync::runtime::RuntimeBuilder;
        use asupersync::time::{TimerDriverHandle, VirtualClock};
        use asupersync::{Budget, Time};

        let clock = Arc::new(VirtualClock::new());
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .with_timer_driver(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock)))
            .build()
            .unwrap();
        let originating = runtime
            .request_cx_with_budget(Budget::INFINITE.with_deadline(Time::from_nanos(10_000_000)));
        let fresh = Cx::for_testing();
        let original =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        let cancellation = McpRequestCancellation::new();
        let first = original
            .execute_subscription_with_retained_lifetime(
                &originating,
                catalog_subscription_request(74),
                SubscriptionTimeoutPolicy::default(),
                Some(&cancellation),
                None,
            )
            .unwrap();
        let lifetime = first.subscription_lifetime().unwrap();
        let replacement =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        let mut restored = replacement
            .execute_subscription_with_retained_lifetime(
                &lifetime.caller,
                catalog_subscription_request(75),
                SubscriptionTimeoutPolicy::default(),
                lifetime.request_cancellation.as_ref(),
                Some(lifetime.absolute_deadline),
            )
            .unwrap();
        let observed_at = Instant::now();
        clock.advance(9_999_999);
        replacement.poll_timeouts_at(&fresh, observed_at).unwrap();
        assert_eq!(replacement.pending_records().len(), 1);
        clock.advance(1);
        assert!(lifetime.is_stopped());
        replacement.poll_timeouts_at(&fresh, observed_at).unwrap();
        assert!(replacement.pending_records().is_empty());
        assert_eq!(
            replacement
                .try_take_response(&mut restored)
                .unwrap_err()
                .code,
            McpErrorCode::RequestCancelled
        );
        let sent = replacement.state.borrow().transport.sent.len();
        assert!(
            replacement
                .execute_subscription_with_retained_lifetime(
                    &lifetime.caller,
                    catalog_subscription_request(76),
                    SubscriptionTimeoutPolicy::default(),
                    lifetime.request_cancellation.as_ref(),
                    Some(lifetime.absolute_deadline),
                )
                .is_err()
        );
        assert_eq!(replacement.state.borrow().transport.sent.len(), sent);
        assert!(fresh.checkpoint().is_ok());
        drop(restored);
        drop(replacement);
        drop(lifetime);
        drop(first);
        drop(original);
        drop(originating);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    #[test]
    #[cfg(unix)]
    fn subscription_restoration_preserves_original_cancellation_token() {
        let caller = Cx::for_testing();
        let cancellation = McpRequestCancellation::new();
        let original =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        let first = original
            .execute_subscription_with_retained_lifetime(
                &caller,
                catalog_subscription_request(77),
                SubscriptionTimeoutPolicy::default(),
                Some(&cancellation),
                None,
            )
            .unwrap();
        let lifetime = first.subscription_lifetime().unwrap();
        cancellation.cancel();
        assert!(lifetime.is_stopped());
        let replacement =
            RequestExecutor::with_protocol_era(ScriptedTransport::new([]), ProtocolEra::Modern2026);
        assert!(
            replacement
                .execute_subscription_with_retained_lifetime(
                    &lifetime.caller,
                    catalog_subscription_request(78),
                    SubscriptionTimeoutPolicy::default(),
                    lifetime.request_cancellation.as_ref(),
                    Some(lifetime.absolute_deadline),
                )
                .is_err()
        );
        assert!(replacement.pending_records().is_empty());
        assert!(replacement.state.borrow().transport.sent.is_empty());
        assert!(caller.checkpoint().is_ok());
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn unit_task_01_executor_subscription_wrong_task_negative_unchanged_state() {
        let cx = Cx::for_testing();
        let requested_task = TaskId::parse("task-73").expect("bounded requested task id");
        let foreign_task = TaskId::parse("task-74").expect("bounded foreign task id");
        let executor = RequestExecutor::with_result_peer_era(
            ScriptedTransport::new([
                Ok(tasks_subscription_acknowledgement(73, &requested_task)),
                Ok(tasks_status_notification(73, &foreign_task)),
            ]),
            ResultPeerEra::Modern,
        );
        let subscription = executor
            .execute_tasks_subscription(&cx, tasks_subscription_request(73, &requested_task))
            .expect("baseline exact Tasks subscription commits");
        executor
            .drive(&cx)
            .expect("baseline acknowledgement is admitted");
        let before_pending = executor.pending_records();
        let before_accepted = executor
            .state
            .borrow()
            .task_subscriptions
            .get(&(RequestId::Number(73), subscription.generation()))
            .and_then(|subscription| subscription.accepted_filter.clone());
        let before_accepted_snapshot =
            serde_json::to_value(&before_accepted).expect("accepted filter snapshot serializes");

        let error = executor
            .drive(&cx)
            .expect_err("changing only taskId to an unacknowledged task must reject the event");
        assert_eq!(error.code, McpErrorCode::InvalidRequest);
        assert_eq!(executor.pending_records(), before_pending);
        let after_accepted = executor
            .state
            .borrow()
            .task_subscriptions
            .get(&(RequestId::Number(73), subscription.generation()))
            .and_then(|subscription| subscription.accepted_filter.clone());
        assert_eq!(
            serde_json::to_value(after_accepted).expect("accepted filter snapshot serializes"),
            before_accepted_snapshot,
        );
        assert!(
            executor
                .take_tasks_subscription_notifications(&subscription)
                .expect("rejected event leaves the listener queue unchanged")
                .is_empty()
        );
        assert_eq!(executor.state.borrow().transport.sent.len(), 1);
        assert_eq!(executor.terminal_records().len(), 0);
        assert_eq!(executor.take_cancellation_events().len(), 0);
        assert!(executor.take_notifications().is_empty());
    }

    fn cache_tools_list_request() -> CoreRequest {
        CoreRequest::Final(fastmcp_protocol::FinalCoreRequest::ToolsList(
            fastmcp_protocol::FinalListParams {
                meta: fastmcp_protocol::common_types::OpenMetadata::default(),
                cursor: None,
                include_tags: None,
                exclude_tags: None,
            },
        ))
    }

    #[test]
    fn cache_03_peer_ttl_uses_exact_protocol_integer_rules() {
        let request = cache_tools_list_request();
        let decode = |ttl: &str| {
            let source = format!(
                r#"{{"resultType":"complete","tools":[],"ttlMs":{ttl},"cacheScope":"private"}}"#
            );
            let typed = serde_json::from_str(&source).unwrap();
            decode_core_result_with_cache_ttl_from_source(&request, &typed, Some(&source))
        };
        for (ttl, millis) in [
            ("-0", 0),
            ("-0.00e+5", 0),
            ("6.00e4", 60_000),
            ("18446744073709551615", u64::MAX),
        ] {
            let (result, diagnostic) = decode(ttl).unwrap();
            assert_eq!(diagnostic, None, "{ttl}");
            let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = result else {
                panic!("expected tools/list");
            };
            assert_eq!(result.payload.ttl_ms.try_as_millis(), Ok(millis));
        }
        for ttl in ["-1", "-1.5e1", "-10e-1"] {
            let (result, diagnostic) = decode(ttl).unwrap();
            assert_eq!(diagnostic, Some(FinalCacheTtlDiagnostic::Negative));
            assert!(result.encode().unwrap().contains("\"ttlMs\":0"));
        }
        for ttl in [
            "-1.5",
            "-15e-1",
            "0.5",
            "18446744073709551616",
            "null",
            "false",
            r#""-1""#,
            "[]",
            "{}",
        ] {
            assert_eq!(
                decode(ttl).unwrap_err().code,
                McpErrorCode::InvalidRequest,
                "{ttl}"
            );
        }
    }

    #[test]
    fn cache_03_correlated_ttl_requires_the_original_response() {
        let request = cache_tools_list_request();
        for (source, reason) in [
            (
                r#"{"tools":[],"cacheScope":"private"}"#,
                FinalCacheTtlDiagnostic::Missing,
            ),
            (
                r#"{"tools":[],"ttlMs":-1,"cacheScope":"private"}"#,
                FinalCacheTtlDiagnostic::Negative,
            ),
        ] {
            let id = RequestId::Number(2);
            let mut response =
                JsonRpcResponse::success_with_raw_result(id, source.into(), 4_096).unwrap();
            assert!(request.decode_response_result(&response, source).is_err());
            let decoded = decode_core_response_with_cache_ttl(&request, &response, source).unwrap();
            let CoreResult::Final(FinalCoreResult::ToolsList { result, diagnostic }) = decoded
            else {
                panic!("expected a complete tools/list");
            };
            assert_eq!(result.payload.ttl_ms.as_str(), "0");
            assert_eq!(
                diagnostic,
                Some(ResultPeerDiagnostic::ModernMissingResultTypeWithCacheTtlDeviation(reason))
            );
            let different = r#"{"tools":[],"ttlMs":-2,"cacheScope":"private"}"#;
            assert!(decode_core_response_with_cache_ttl(&request, &response, different).is_err());
            response.id = None;
            assert!(decode_core_response_with_cache_ttl(&request, &response, source).is_err());
        }

        // Missing TTL is the only permitted cache-hint omission.
        let source = r#"{"resultType":"complete","tools":[]}"#;
        let typed = serde_json::from_str(source).unwrap();
        let response = JsonRpcResponse::success(RequestId::Number(2), typed);
        assert!(decode_core_response_with_cache_ttl(&request, &response, source).is_err());
    }

    #[test]
    fn cache_03_ttl_compatibility_checks_original_source_before_rewriting() {
        let request = cache_tools_list_request();
        let source = r#"{"resultType":"complete","tools":[],"nested":{"ttlMs":42},"ttl\u004ds":-1,"cacheScope":"private"}"#;
        let typed = serde_json::from_str(source).unwrap();
        let (result, diagnostic) =
            decode_core_result_with_cache_ttl_from_source(&request, &typed, Some(source)).unwrap();
        assert_eq!(diagnostic, Some(FinalCacheTtlDiagnostic::Negative));
        let encoded = result.encode().unwrap();
        assert!(encoded.contains("\"nested\":{\"ttlMs\":42}"));
        assert!(encoded.contains("\"ttlMs\":0"));
        for other in ["-2", "0", "60000", "null"] {
            let mismatch = source.replace("-1", other);
            assert!(
                decode_core_result_with_cache_ttl_from_source(&request, &typed, Some(&mismatch))
                    .is_err()
            );
        }
    }

    #[test]
    fn cache_03_tolerates_missing_and_negative_cache_ttl_as_immediately_stale() {
        let request = cache_tools_list_request();

        let (missing, missing_diagnostic) = decode_core_result_with_cache_ttl_from_source(
            &request,
            &serde_json::json!({
                "resultType": "complete",
                "tools": [],
                "cacheScope": "private",
            }),
            None,
        )
        .expect("a missing peer TTL is normalized to zero freshness");
        assert_eq!(missing_diagnostic, Some(FinalCacheTtlDiagnostic::Missing));
        assert!(matches!(
            missing,
            CoreResult::Final(FinalCoreResult::ToolsList { result, .. })
                if result.payload.ttl_ms.try_as_millis() == Ok(0)
                    && result.payload.ttl_ms.as_str() == "0"
        ));

        let (negative, negative_diagnostic) = decode_core_result_with_cache_ttl_from_source(
            &request,
            &serde_json::json!({
                "resultType": "complete",
                "tools": [],
                "ttlMs": -1,
                "cacheScope": "private",
            }),
            None,
        )
        .expect("a negative integer peer TTL is normalized to zero freshness");
        assert_eq!(negative_diagnostic, Some(FinalCacheTtlDiagnostic::Negative));
        assert!(matches!(
            negative,
            CoreResult::Final(FinalCoreResult::ToolsList { result, .. })
                if result.payload.ttl_ms.try_as_millis() == Ok(0)
                    && result.payload.ttl_ms.as_str() == "0"
        ));

        let exact_source = r#"{"resultType":"complete","tools":[],"zeta":{"second":2,"first":1},"ttlMs":-1,"cacheScope":"private","alpha":1.20e+4}"#;
        let exact_value = serde_json::from_str(exact_source).expect("exact TTL source is JSON");
        let (exact, diagnostic) = decode_core_result_with_cache_ttl_from_source(
            &request,
            &exact_value,
            Some(exact_source),
        )
        .expect("negative TTL compatibility retains every other source lexeme");
        assert_eq!(diagnostic, Some(FinalCacheTtlDiagnostic::Negative));
        let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = exact else {
            panic!("exact TTL source selects tools/list");
        };
        assert_eq!(result.payload.ttl_ms.as_str(), "0");
        assert_eq!(
            result
                .payload
                .ttl_ms
                .try_as_millis()
                .expect("normalized TTL fits the local duration domain"),
            0
        );
        assert_eq!(
            result
                .extras
                .members()
                .iter()
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>(),
            vec!["zeta", "alpha"],
        );
        assert_eq!(
            result.extras.members()[1].value,
            fastmcp_protocol::ExactJsonValue::Number("1.20e+4".to_owned()),
        );

        assert!(
            decode_core_result_with_cache_ttl_from_source(
                &request,
                &serde_json::json!({
                    "resultType": "complete",
                    "tools": [],
                    "ttlMs": 1.5,
                    "cacheScope": "private",
                }),
                None,
            )
            .is_err()
        );
    }
}
