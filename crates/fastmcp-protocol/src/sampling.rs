//! Bounded, host-driven orchestration for final-protocol sampling tool loops.
//!
//! This is not a model client, tool executor, or source of authorization. The
//! host admits the peer's sampling capabilities, approves each disclosure and
//! executes tools in its own request context. This controller retains the exact
//! final wire types and validates a whole tool batch before exposing any calls.
//! It never retries a model request or a tool side effect automatically.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use crate::common_types::SamplingContentBlock;
use crate::jsonrpc::RawJsonUsage;
use crate::{
    AdmittedSchema, FinalCreateMessageResult, FinalEmbeddedCreateMessageParams,
    FinalInputResponseCorrelationError, FinalSamplingMessage, FinalSamplingMessageContent,
    FinalToolChoiceMode, MAX_RAW_JSON_AGGREGATE_NUMBER_BYTES, MAX_RAW_JSON_CONTAINER_ENTRIES,
    RawJsonAdmissionError, Role, admit_final_schema,
};

/// Immutable local work limits. These restrict orchestration, not model billing
/// or the duration/side effects of a host's tool implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SamplingToolLoopLimits {
    max_rounds: usize,
    max_tool_calls: usize,
    byte_ceiling: usize,
    max_tokens_per_call: u32,
}

impl SamplingToolLoopLimits {
    /// Constructs limits within absolute ceilings of 1,024 model rounds, 4,096
    /// total tool calls, and 16 MiB per retained request/result representation.
    /// Zero tool calls is useful for a text/image/audio-only conversation.
    pub fn new(
        max_rounds: usize,
        max_tool_calls: usize,
        byte_ceiling: usize,
    ) -> Result<Self, SamplingToolLoopError> {
        if !(1..=1_024).contains(&max_rounds)
            || max_tool_calls > 4_096
            || !(1..=16 * 1024 * 1024).contains(&byte_ceiling)
        {
            return Err(SamplingToolLoopError::InvalidLimits);
        }
        Ok(Self {
            max_rounds,
            max_tool_calls,
            byte_ceiling,
            max_tokens_per_call: u32::MAX,
        })
    }

    /// Set the largest positive `maxTokens` a single model request may
    /// specify. The default is the full unsigned 32-bit range. Use the
    /// smaller of the provider and deployment limits. This does not meter
    /// tokens actually generated or aggregate spending across rounds.
    pub fn with_max_tokens_per_call(mut self, maximum: u32) -> Result<Self, SamplingToolLoopError> {
        if maximum == 0 {
            return Err(SamplingToolLoopError::InvalidLimits);
        }
        self.max_tokens_per_call = maximum;
        Ok(self)
    }
}

impl Default for SamplingToolLoopLimits {
    fn default() -> Self {
        Self {
            max_rounds: 16,
            max_tool_calls: 128,
            byte_ceiling: 4 * 1024 * 1024,
            max_tokens_per_call: u32::MAX,
        }
    }
}

/// Sanitized orchestration errors. No model text, arguments, schema, tool
/// names/IDs, credentials, or raw validator diagnostics are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SamplingToolLoopError {
    InvalidLimits,
    InvalidRequest,
    InvalidSchema,
    InvalidHistory,
    InvalidResponse,
    InvalidToolResults,
    UnknownTool,
    InvalidToolInput,
    InvalidToolOutput,
    RepeatedToolId,
    ToolChoiceViolation,
    RoundLimit,
    ToolCallLimit,
    /// The exact requested token count is outside the configured positive range.
    TokenLimit,
    ByteLimit,
    /// The conversation would exceed the JSON entry or aggregate number limit.
    StructureLimit,
    WrongPhase,
    Closed,
}

impl fmt::Display for SamplingToolLoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sampling tool loop: {self:?}")
    }
}

impl std::error::Error for SamplingToolLoopError {}

/// The next host action after admitting one model response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SamplingToolLoopStep {
    /// Review and execute the calls exposed by `pending_tool_calls`.
    Tools { count: usize },
    /// Read the unmodified model response using `result`.
    Complete,
}

struct ToolSchemas {
    input: AdmittedSchema,
    output: Option<AdmittedSchema>,
}

// The execution loop and embedded reply consumers must agree on what each
// declared tool accepts, including schemas edited after deserialization.
fn admit_tool_catalog(
    request: &FinalEmbeddedCreateMessageParams,
) -> Result<BTreeMap<String, ToolSchemas>, SamplingToolLoopError> {
    let mut schemas = BTreeMap::new();
    for tool in request.tools.iter().flatten() {
        if tool.name.is_empty() || schemas.contains_key(&tool.name) {
            return Err(SamplingToolLoopError::InvalidRequest);
        }
        if tool.input_schema.get("type").and_then(Value::as_str) != Some("object")
            || tool
                .output_schema
                .as_ref()
                .is_some_and(|schema| !schema.is_object())
        {
            return Err(SamplingToolLoopError::InvalidSchema);
        }
        let input = admit_final_schema(tool.input_schema.clone())
            .map_err(|_| SamplingToolLoopError::InvalidSchema)?;
        let output = tool
            .output_schema
            .clone()
            .map(admit_final_schema)
            .transpose()
            .map_err(|_| SamplingToolLoopError::InvalidSchema)?;
        schemas.insert(tool.name.clone(), ToolSchemas { input, output });
    }
    if schemas.is_empty() && choice(request) == Some(FinalToolChoiceMode::Required) {
        return Err(SamplingToolLoopError::ToolChoiceViolation);
    }
    Ok(schemas)
}

fn validate_call_input(
    schema: &AdmittedSchema,
    input: &serde_json::Map<String, Value>,
) -> Result<(), SamplingToolLoopError> {
    schema
        .validate(&Value::Object(input.clone()))
        .map_err(|_| SamplingToolLoopError::InvalidToolInput)
}

// Consume the follow-up in the same iteration as its calls. No intervening
// text, unmatched results or unfinished turn may reach the next provider.
fn admit_history(
    request: &FinalEmbeddedCreateMessageParams,
    schemas: &BTreeMap<String, ToolSchemas>,
    max_calls: usize,
) -> Result<BTreeSet<String>, SamplingToolLoopError> {
    let mut used_ids = BTreeSet::new();
    let mut messages = request.messages.iter();
    while let Some(message) = messages.next() {
        let calls = admit_calls(
            &message.content,
            schemas,
            &used_ids,
            SamplingToolLoopError::InvalidHistory,
        )?;
        if calls.is_empty() {
            continue;
        }
        if message.role != Role::Assistant {
            return Err(SamplingToolLoopError::InvalidHistory);
        }
        if used_ids.len().saturating_add(calls.len()) > max_calls {
            return Err(SamplingToolLoopError::ToolCallLimit);
        }
        let results = messages
            .next()
            .filter(|next| next.role == Role::User)
            .ok_or(SamplingToolLoopError::InvalidHistory)?;
        admit_results(blocks(&results.content), &calls, schemas)?;
        used_ids.extend(calls.into_keys());
    }
    Ok(used_ids)
}

// A user message's result array is inside the request, messages array and message.
const RESULT_ARRAY_DEPTH: usize = 3;
// Each appended message occupies a messages slot and has role and content.
const MESSAGE_ENTRIES: usize = 3;

struct ResultBudget {
    capacity: usize,
    minimums: Vec<usize>,
    free: RawJsonUsage,
}

/// Incremental check for one pending batch. Results may arrive in any order.
/// Only IDs and usage are retained. The host still submits the actual results
/// together through [`SamplingToolLoop::submit_tool_results`].
pub struct SamplingToolResultBatch<'a> {
    calls: &'a BTreeMap<String, String>,
    schemas: &'a BTreeMap<String, ToolSchemas>,
    seen: BTreeSet<&'a str>,
    capacity: usize,
    free: RawJsonUsage,
}

impl SamplingToolResultBatch<'_> {
    /// Charge one completion without spending the minimum reserved for its
    /// siblings. An error leaves this batch and the conversation unchanged.
    pub fn accept(
        &mut self,
        expected_id: &str,
        result: &SamplingContentBlock,
    ) -> Result<(), SamplingToolLoopError> {
        let (id, name) = self
            .calls
            .get_key_value(expected_id)
            .ok_or(SamplingToolLoopError::InvalidToolResults)?;
        if self.seen.contains(expected_id) {
            return Err(SamplingToolLoopError::InvalidToolResults);
        }
        let schema = self
            .schemas
            .get(name)
            .ok_or(SamplingToolLoopError::UnknownTool)?;
        let output = schema.output.is_some();
        let minimum = minimum_result_bytes(bounded_wire(id, self.capacity)?, output);
        let available = self.free.bytes + minimum;
        let usage =
            crate::jsonrpc::measure_admitted_value(result, available, RESULT_ARRAY_DEPTH + 1)
                .map_err(result_wire_error)?;
        admit_result(expected_id, result, self.calls, self.schemas)?;
        // The result's enclosing array slot stays charged, even for empty content.
        let entries = (self.free.entries + minimum_result_fields(output))
            .checked_sub(usage.entries)
            .ok_or(SamplingToolLoopError::StructureLimit)?;
        let number_bytes = self
            .free
            .number_bytes
            .checked_sub(usage.number_bytes)
            .ok_or(SamplingToolLoopError::StructureLimit)?;
        self.free = RawJsonUsage {
            bytes: available - usage.bytes,
            entries,
            number_bytes,
        };
        self.seen.insert(id);
        Ok(())
    }
}

enum Phase {
    Ready {
        required_result_bytes: Option<usize>,
    },
    Tools {
        calls: BTreeMap<String, String>,
        budget: ResultBudget,
    },
    Complete(Box<FinalCreateMessageResult>),
    Closed,
}

/// A final sampling conversation with bounded rounds, exact tool correlation,
/// and atomic batch admission. Intentionally not Clone: an executing host must
/// not accidentally fork a pending side effect into multiple orchestration owners.
///
/// The initial history must have balanced tool-use/result pairs. Tool IDs are
/// never reused within this controller, including IDs in the initial history.
/// All local admission failures leave the state unchanged and correctable;
/// after an uncertain external execution the host must `close`, not replay it.
/// Schema checking uses the existing shared admission/validation service and
/// makes no stronger Draft 2020-12 support claim than that service.
pub struct SamplingToolLoop {
    request: Option<FinalEmbeddedCreateMessageParams>,
    schemas: BTreeMap<String, ToolSchemas>,
    used_ids: BTreeSet<String>,
    phase: Phase,
    rounds: usize,
    limits: SamplingToolLoopLimits,
}

impl fmt::Debug for SamplingToolLoop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamplingToolLoop")
            .field("rounds", &self.rounds)
            .field("tool_calls", &self.used_ids.len())
            .field("closed", &matches!(self.phase, Phase::Closed))
            .finish_non_exhaustive()
    }
}

impl SamplingToolLoop {
    /// Admits the complete request, schemas and conversation before any model
    /// call. Wire ingress must still perform duplicate-aware decoding before
    /// constructing these typed values; lost duplicate members cannot be recovered.
    pub fn new(
        request: FinalEmbeddedCreateMessageParams,
        limits: SamplingToolLoopLimits,
    ) -> Result<Self, SamplingToolLoopError> {
        let usage = wire_usage(&request, limits.byte_ceiling)?;
        if request.messages.is_empty() || !request.valid_sampling_numbers() {
            return Err(SamplingToolLoopError::InvalidRequest);
        }
        // The controller never changes maxTokens between model rounds.
        if request
            .max_tokens
            .as_u32()
            .is_none_or(|count| count == 0 || count > limits.max_tokens_per_call)
        {
            return Err(SamplingToolLoopError::TokenLimit);
        }
        let schemas = admit_tool_catalog(&request)?;
        let required = choice(&request) == Some(FinalToolChoiceMode::Required);
        if required && limits.max_tool_calls == 0 {
            return Err(SamplingToolLoopError::ToolChoiceViolation);
        }
        let used_ids = admit_history(&request, &schemas, limits.max_tool_calls)?;
        let required_result_bytes = if required {
            if limits.max_rounds < 2 {
                return Err(SamplingToolLoopError::RoundLimit);
            }
            if used_ids.len() >= limits.max_tool_calls {
                return Err(SamplingToolLoopError::ToolCallLimit);
            }
            Some(required_result_floor(
                usage,
                &schemas,
                &used_ids,
                limits.byte_ceiling,
            )?)
        } else {
            None
        };
        Ok(Self {
            request: Some(request),
            schemas,
            used_ids,
            phase: Phase::Ready {
                required_result_bytes,
            },
            rounds: 0,
            limits,
        })
    }

    /// The exact next request. None means input is pending, complete, or closed.
    /// This borrow conveys neither capability admission nor consent to send it.
    pub fn request(&self) -> Option<&FinalEmbeddedCreateMessageParams> {
        matches!(self.phase, Phase::Ready { .. })
            .then_some(self.request.as_ref())
            .flatten()
    }

    /// Number of model responses accepted by this controller.
    pub fn round_count(&self) -> usize {
        self.rounds
    }

    /// Total admitted calls, including balanced calls in initial history.
    pub fn tool_call_count(&self) -> usize {
        self.used_ids.len()
    }

    /// Lower bound on result bytes when the next request requires a tool.
    /// Such a request also needs at least two model rounds and one new call.
    /// The actual chosen tool, ID and output can increase the cost.
    pub fn required_tool_result_bytes(&self) -> Option<usize> {
        match self.phase {
            Phase::Ready {
                required_result_bytes,
            } => required_result_bytes,
            _ => None,
        }
    }

    /// Admits a whole assistant response before exposing any tool for execution.
    /// Unknown stop reasons remain forward-open. `toolUse` without calls is
    /// rejected, but a response containing calls does not require that optional hint.
    pub fn accept_response(
        &mut self,
        response: FinalCreateMessageResult,
    ) -> Result<SamplingToolLoopStep, SamplingToolLoopError> {
        self.require_ready()?;
        if self.rounds >= self.limits.max_rounds {
            return Err(SamplingToolLoopError::RoundLimit);
        }
        bounded_wire(&response, self.limits.byte_ceiling)?;
        if response.role != Role::Assistant || blocks(&response.content).is_empty() {
            return Err(SamplingToolLoopError::InvalidResponse);
        }
        let calls = admit_calls(
            &response.content,
            &self.schemas,
            &self.used_ids,
            SamplingToolLoopError::InvalidResponse,
        )?;
        let request = self.request.as_ref().ok_or(SamplingToolLoopError::Closed)?;
        if (calls.is_empty() && choice(request) == Some(FinalToolChoiceMode::Required))
            || (!calls.is_empty() && choice(request) == Some(FinalToolChoiceMode::None))
        {
            return Err(SamplingToolLoopError::ToolChoiceViolation);
        }
        if calls.is_empty() {
            if response.stop_reason.as_deref() == Some("toolUse") {
                return Err(SamplingToolLoopError::InvalidResponse);
            }
            self.rounds += 1;
            self.phase = Phase::Complete(Box::new(response));
            return Ok(SamplingToolLoopStep::Complete);
        }
        // Refuse before tool execution when no model round remains to consume
        // the results. The host can instead request a final non-tool response.
        if self.rounds + 1 >= self.limits.max_rounds {
            return Err(SamplingToolLoopError::RoundLimit);
        }
        if self.used_ids.len().saturating_add(calls.len()) > self.limits.max_tool_calls {
            return Err(SamplingToolLoopError::ToolCallLimit);
        }
        let mut next = request.clone();
        next.messages.push(FinalSamplingMessage {
            role: response.role,
            content: response.content,
            meta: response.meta,
        });
        // Prepare the choice on the private successor before sizing it. The
        // host cannot read this request until submit_tool_results succeeds.
        if let Some(tool_choice) = &mut next.tool_choice
            && tool_choice.mode == Some(FinalToolChoiceMode::Required)
        {
            tool_choice.mode = Some(FinalToolChoiceMode::Auto);
        }
        let count = calls.len();
        let budget = result_budget(&next, count, self.limits.byte_ceiling, &self.schemas)?;
        self.request = Some(next);
        self.used_ids.extend(calls.keys().cloned());
        self.rounds += 1;
        self.phase = Phase::Tools { calls, budget };
        Ok(SamplingToolLoopStep::Tools { count })
    }

    /// Exact admitted tool-use blocks, in model order. Text, audio, image and
    /// metadata remain in the retained assistant message without being flattened.
    pub fn pending_tool_calls(&self) -> impl Iterator<Item = &SamplingContentBlock> {
        let content = if matches!(self.phase, Phase::Tools { .. }) {
            self.request
                .as_ref()
                .and_then(|r| r.messages.last())
                .map(|m| &m.content)
        } else {
            None
        };
        content
            .into_iter()
            .flat_map(blocks)
            .filter(|block| matches!(block, SamplingContentBlock::ToolUse { .. }))
    }

    /// Returns the maximum sum of encoded result block sizes and the minimum
    /// size per call in the same order as `pending_tool_calls`. The capacity
    /// already excludes message and array framing. Each minimum includes the
    /// ID and, for a tool with an output schema, the shortest legal error reply.
    pub fn pending_tool_result_budget(&self) -> Option<(usize, &[usize])> {
        match &self.phase {
            Phase::Tools { budget, .. } => Some((budget.capacity, &budget.minimums)),
            _ => None,
        }
    }

    /// Start checking completions against the remaining conversation limits.
    /// Keep the same batch until all calls complete, including across yields.
    pub fn pending_tool_result_batch(
        &self,
    ) -> Result<SamplingToolResultBatch<'_>, SamplingToolLoopError> {
        match &self.phase {
            Phase::Tools { calls, budget } => Ok(SamplingToolResultBatch {
                calls,
                schemas: &self.schemas,
                seen: BTreeSet::new(),
                capacity: budget.capacity,
                free: budget.free,
            }),
            Phase::Closed => Err(SamplingToolLoopError::Closed),
            _ => Err(SamplingToolLoopError::WrongPhase),
        }
    }

    /// Check a completion at its destination depth, including its call ID and
    /// output schema, before starting more work. This leaves all calls pending.
    /// Use [`Self::pending_tool_result_batch`] to account for earlier completions.
    pub fn validate_pending_tool_result(
        &self,
        expected_id: &str,
        result: &SamplingContentBlock,
    ) -> Result<(), SamplingToolLoopError> {
        self.pending_tool_result_batch()?
            .accept(expected_id, result)
    }

    /// Appends one user message consisting solely of results for the entire
    /// pending batch. Missing, duplicate, foreign and mixed-content results are
    /// refused atomically. Host completion order need not equal model order.
    /// After the first completed batch, an explicit `required` choice becomes
    /// `auto` on the next request so the model can finish or ask for more tools.
    /// Explicit JSON null structured content is retained, not treated as absent.
    pub fn submit_tool_results(
        &mut self,
        results: Vec<SamplingContentBlock>,
    ) -> Result<(), SamplingToolLoopError> {
        let pending = match &self.phase {
            Phase::Tools { calls, .. } => calls,
            Phase::Closed => return Err(SamplingToolLoopError::Closed),
            _ => return Err(SamplingToolLoopError::WrongPhase),
        };
        crate::jsonrpc::measure_admitted_value(
            &results,
            self.limits.byte_ceiling,
            RESULT_ARRAY_DEPTH,
        )
        .map_err(result_wire_error)?;
        admit_results(&results, pending, &self.schemas)?;
        let mut next = self
            .request
            .as_ref()
            .ok_or(SamplingToolLoopError::Closed)?
            .clone();
        next.messages.push(FinalSamplingMessage {
            role: Role::User,
            content: FinalSamplingMessageContent::Blocks(results),
            meta: None,
        });
        bounded_wire(&next, self.limits.byte_ceiling)?;
        self.request = Some(next);
        self.phase = Phase::Ready {
            required_result_bytes: None,
        };
        Ok(())
    }

    /// The complete model response, without changing its content shape or hints.
    pub fn result(&self) -> Option<&FinalCreateMessageResult> {
        match &self.phase {
            Phase::Complete(result) => Some(result),
            _ => None,
        }
    }

    /// Retires this owner and releases retained conversation data. This does not
    /// roll back or cancel external effects; the host owns their cancellation.
    pub fn close(&mut self) {
        self.phase = Phase::Closed;
        self.request = None;
        self.schemas.clear();
        self.used_ids.clear();
    }

    fn require_ready(&self) -> Result<(), SamplingToolLoopError> {
        match self.phase {
            Phase::Ready { .. } => Ok(()),
            Phase::Closed => Err(SamplingToolLoopError::Closed),
            _ => Err(SamplingToolLoopError::WrongPhase),
        }
    }
}

fn choice(request: &FinalEmbeddedCreateMessageParams) -> Option<FinalToolChoiceMode> {
    request.tool_choice.as_ref().and_then(|choice| choice.mode)
}

fn blocks(content: &FinalSamplingMessageContent) -> &[SamplingContentBlock] {
    match content {
        FinalSamplingMessageContent::Block(block) => std::slice::from_ref(block),
        FinalSamplingMessageContent::Blocks(blocks) => blocks,
    }
}

struct OfferedTools {
    inputs: BTreeMap<String, AdmittedSchema>,
    used_ids: BTreeSet<String>,
}

impl OfferedTools {
    fn schemas(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.inputs
            .iter()
            .map(|(name, input)| (name.as_str(), input.schema()))
    }
}

/// The input validators and prior call IDs for one sampling request.
/// Clones share the issued constraints. An offer grants no execution authority.
#[derive(Clone)]
pub struct SamplingToolOffer(Arc<OfferedTools>);

impl PartialEq for SamplingToolOffer {
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        self.0.used_ids == other.0.used_ids && self.0.schemas().eq(other.0.schemas())
    }
}

impl Eq for SamplingToolOffer {}

impl SamplingToolOffer {
    /// Check tool calls against this offer after admitting the original
    /// response shape. A registry can do this once it knows the response key.
    pub fn validate_calls(
        &self,
        answer: &FinalCreateMessageResult,
    ) -> Result<(), FinalInputResponseCorrelationError> {
        answer
            .validate_tool_turn(Some(self))
            .map_err(|_| FinalInputResponseCorrelationError::InvalidSamplingContent)
    }
}

impl fmt::Debug for SamplingToolOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamplingToolOffer")
            .field("count", &self.0.inputs.len())
            .finish_non_exhaustive()
    }
}

impl FinalEmbeddedCreateMessageParams {
    // Wire admission checks the original decimal lexemes. A host can also
    // construct or edit the typed floating-point values directly.
    fn valid_sampling_numbers(&self) -> bool {
        if self.temperature.is_some_and(|value| !value.is_finite()) {
            return false;
        }
        self.model_preferences
            .as_ref()
            .is_none_or(crate::ModelPreferences::valid_priorities)
    }

    /// Validate an authored descriptor before conversion to an inputRequests
    /// map can discard duplicate members or turn nonfinite values into null.
    /// Four containers enclose params in a JSON-RPC input-required result.
    pub fn validate_for_input_requests(
        &self,
    ) -> Result<SamplingToolOffer, FinalInputResponseCorrelationError> {
        let invalid = FinalInputResponseCorrelationError::InvalidInputRequest;
        crate::jsonrpc::measure_admitted_value(
            self,
            fastmcp_core::limits::HARD_JSON_RPC_MAX_BODY_BYTES,
            4,
        )
        .map_err(|_| invalid)?;
        self.tool_offer()
    }

    /// Capture the effective tool offer before transferring the request to a host.
    /// Check the history against both schemas before applying the next turn's
    /// tool choice. Retain only the validators and IDs needed for the reply.
    pub fn tool_offer(&self) -> Result<SamplingToolOffer, FinalInputResponseCorrelationError> {
        let invalid = FinalInputResponseCorrelationError::InvalidInputRequest;
        if !self.valid_sampling_numbers() {
            return Err(invalid);
        }
        let schemas = admit_tool_catalog(self).map_err(|_| invalid)?;
        // Dispatchers set their own execution limits. Each historical call
        // necessarily occupies at least one entry in the admitted document.
        let used_ids =
            admit_history(self, &schemas, MAX_RAW_JSON_CONTAINER_ENTRIES).map_err(|_| invalid)?;
        let inputs = if choice(self) == Some(FinalToolChoiceMode::None) {
            BTreeMap::new()
        } else {
            schemas
                .into_iter()
                .map(|(name, schema)| (name, schema.input))
                .collect()
        };
        Ok(SamplingToolOffer(Arc::new(OfferedTools {
            inputs,
            used_ids,
        })))
    }
}

impl FinalCreateMessageResult {
    /// Check original typed members before a server converts an answer to
    /// JSON. The registry still needs to check the offer at the matching key.
    pub fn validate_input_response_shape(&self) -> Result<(), FinalInputResponseCorrelationError> {
        self.validate_embedded_answer(fastmcp_core::limits::HARD_JSON_RPC_MAX_BODY_BYTES, 3)
            .map_err(|_| FinalInputResponseCorrelationError::InvalidSamplingContent)
    }

    /// Check a locally authored sampling answer before converting it into a
    /// map. The enclosing JSON-RPC request, params and inputResponses object
    /// already consume three levels of nesting. The caller still checks the
    /// complete request against the transport's configured byte limit.
    pub fn validate_for_input_responses(
        &self,
        offer: &SamplingToolOffer,
    ) -> Result<(), FinalInputResponseCorrelationError> {
        self.validate_input_response_shape()?;
        offer.validate_calls(self)
    }

    // A model may ask for tools. Only a subsequent history message may
    // carry their results. A raw bridge reply can precede request lookup.
    pub(crate) fn validate_tool_turn(
        &self,
        offer: Option<&SamplingToolOffer>,
    ) -> Result<(), SamplingToolLoopError> {
        let mut ids = BTreeSet::new();
        for block in blocks(&self.content) {
            let (id, name, input) = match block {
                SamplingContentBlock::ToolResult { .. } => {
                    return Err(SamplingToolLoopError::InvalidResponse);
                }
                SamplingContentBlock::ToolUse {
                    id, name, input, ..
                } => (id, name, input),
                _ => continue,
            };
            if self.role != Role::Assistant || id.is_empty() || name.is_empty() || !ids.insert(id) {
                return Err(SamplingToolLoopError::InvalidResponse);
            }
            if let Some(offer) = offer {
                if offer.0.used_ids.contains(id) {
                    return Err(SamplingToolLoopError::RepeatedToolId);
                }
                let schema = offer
                    .0
                    .inputs
                    .get(name)
                    .ok_or(SamplingToolLoopError::UnknownTool)?;
                validate_call_input(schema, input)?;
            }
        }
        Ok(())
    }

    pub(crate) fn validate_embedded_answer(
        &self,
        byte_limit: usize,
        enclosing_containers: usize,
    ) -> Result<(), SamplingToolLoopError> {
        let invalid = SamplingToolLoopError::InvalidResponse;
        crate::jsonrpc::measure_admitted_value(self, byte_limit, enclosing_containers)
            .map_err(|error| wire_error(error, invalid))?;
        for block in blocks(&self.content) {
            block.validate_content().map_err(|_| invalid)?;
        }
        Ok(())
    }
}

fn admit_calls(
    content: &FinalSamplingMessageContent,
    schemas: &BTreeMap<String, ToolSchemas>,
    used: &BTreeSet<String>,
    invalid_content: SamplingToolLoopError,
) -> Result<BTreeMap<String, String>, SamplingToolLoopError> {
    let mut calls = BTreeMap::new();
    for block in blocks(content) {
        if matches!(block, SamplingContentBlock::ToolResult { .. }) {
            return Err(invalid_content);
        }
        block.validate_content().map_err(|_| invalid_content)?;
        let SamplingContentBlock::ToolUse {
            id, name, input, ..
        } = block
        else {
            continue;
        };
        if id.is_empty() || used.contains(id) || calls.insert(id.clone(), name.clone()).is_some() {
            return Err(SamplingToolLoopError::RepeatedToolId);
        }
        let schema = schemas
            .get(name)
            .ok_or(SamplingToolLoopError::UnknownTool)?;
        validate_call_input(&schema.input, input)?;
    }
    Ok(calls)
}

fn admit_results(
    results: &[SamplingContentBlock],
    pending: &BTreeMap<String, String>,
    schemas: &BTreeMap<String, ToolSchemas>,
) -> Result<(), SamplingToolLoopError> {
    if results.len() != pending.len() || results.is_empty() {
        return Err(SamplingToolLoopError::InvalidToolResults);
    }
    let mut seen = BTreeSet::new();
    for result in results {
        let SamplingContentBlock::ToolResult { tool_use_id, .. } = result else {
            return Err(SamplingToolLoopError::InvalidToolResults);
        };
        if !seen.insert(tool_use_id) {
            return Err(SamplingToolLoopError::InvalidToolResults);
        }
        admit_result(tool_use_id, result, pending, schemas)?;
    }
    Ok(())
}

fn admit_result(
    expected_id: &str,
    result: &SamplingContentBlock,
    pending: &BTreeMap<String, String>,
    schemas: &BTreeMap<String, ToolSchemas>,
) -> Result<(), SamplingToolLoopError> {
    let SamplingContentBlock::ToolResult {
        tool_use_id,
        structured_content,
        is_error,
        ..
    } = result
    else {
        return Err(SamplingToolLoopError::InvalidToolResults);
    };
    if tool_use_id != expected_id {
        return Err(SamplingToolLoopError::InvalidToolResults);
    }
    let name = pending
        .get(expected_id)
        .ok_or(SamplingToolLoopError::InvalidToolResults)?;
    result
        .validate_content()
        .map_err(|_| SamplingToolLoopError::InvalidToolResults)?;
    let schema = schemas
        .get(name)
        .ok_or(SamplingToolLoopError::UnknownTool)?;
    if let Some(output) = &schema.output {
        // Errors may omit output. Any supplied value, including explicit
        // null, still travels in the conversation under this tool's schema.
        if let Some(value) = structured_content {
            output
                .validate(value)
                .map_err(|_| SamplingToolLoopError::InvalidToolOutput)?;
        } else if *is_error != Some(true) {
            return Err(SamplingToolLoopError::InvalidToolOutput);
        }
    }
    Ok(())
}

fn minimum_result_fields(needs_output: bool) -> usize {
    // type, toolUseId, content, and optionally structuredContent or isError.
    3 + usize::from(needs_output)
}

fn minimum_result_bytes(id_bytes: usize, needs_output: bool) -> usize {
    let envelope = br#"{"type":"tool_result","toolUseId":"","content":[]}"#.len() - 2;
    // A success with an output schema must include structuredContent. Even
    // the shortest such member is longer than an explicit application error.
    let extra = if needs_output {
        br#","isError":true"#.len()
    } else {
        0
    };
    envelope + id_bytes + extra
}

fn result_framing(count: usize) -> usize {
    // One comma before the user message, then count - 1 between results.
    br#"{"role":"user","content":[]}"#.len() + count
}

fn required_result_floor(
    request: RawJsonUsage,
    schemas: &BTreeMap<String, ToolSchemas>,
    used_ids: &BTreeSet<String>,
    ceiling: usize,
) -> Result<usize, SamplingToolLoopError> {
    // A fresh ID needs two quotes plus one byte unless history used every
    // unescaped ASCII ID. Two-byte pairs outnumber the 4,096-call ceiling.
    const SINGLE_BYTE_IDS: usize = 128 - 32 - 2; // Exclude controls, quote and backslash.
    let used_single_byte_ids = used_ids
        .iter()
        .filter(|id| matches!(id.as_bytes(), [b' '..=0x7f]) && !matches!(id.as_str(), "\"" | "\\"))
        .count();
    let id_bytes = 3 + usize::from(used_single_byte_ids == SINGLE_BYTE_IDS);
    // Allow the smallest possible assistant call with an empty input, one
    // result and the shorter automatic choice. No tool is actually selected.
    let assistant =
        br#",{"role":"assistant","content":{"type":"tool_use","id":"","name":"","input":{}}}"#;
    // Both the encoded name and ID already include their own pair of quotes.
    let call_framing = assistant.len() - 4;
    let automatic = request.bytes - "required".len() + "auto".len();
    let fixed = automatic + call_framing + id_bytes + result_framing(1);
    // Two messages, the four tool_use fields, and one result array slot.
    let entries = request.entries + 2 * MESSAGE_ENTRIES + 4 + 1;
    let mut minimum = None;
    let mut refusal = SamplingToolLoopError::StructureLimit;
    for (name, schema) in schemas {
        let fields = minimum_result_fields(schema.output.is_some());
        if entries + fields > MAX_RAW_JSON_CONTAINER_ENTRIES {
            continue;
        }
        refusal = SamplingToolLoopError::ByteLimit;
        let name_bytes = bounded_wire(name, ceiling)?;
        let result_bytes = minimum_result_bytes(id_bytes, schema.output.is_some());
        if fixed + name_bytes + result_bytes <= ceiling {
            // Without an output schema this is the smallest legal result.
            if schema.output.is_none() {
                return Ok(result_bytes);
            }
            minimum = Some(result_bytes);
        }
    }
    minimum.ok_or(refusal)
}

fn result_budget(
    next: &FinalEmbeddedCreateMessageParams,
    count: usize,
    ceiling: usize,
    schemas: &BTreeMap<String, ToolSchemas>,
) -> Result<ResultBudget, SamplingToolLoopError> {
    let usage = wire_usage(next, ceiling)?;
    let capacity = ceiling
        .checked_sub(usage.bytes + result_framing(count))
        .ok_or(SamplingToolLoopError::ByteLimit)?;
    let assistant = next
        .messages
        .last()
        .ok_or(SamplingToolLoopError::WrongPhase)?;
    let mut free = RawJsonUsage {
        bytes: capacity,
        entries: MAX_RAW_JSON_CONTAINER_ENTRIES
            .checked_sub(usage.entries + MESSAGE_ENTRIES + count)
            .ok_or(SamplingToolLoopError::StructureLimit)?,
        number_bytes: MAX_RAW_JSON_AGGREGATE_NUMBER_BYTES - usage.number_bytes,
    };
    let mut minimums = Vec::with_capacity(count);
    for block in blocks(&assistant.content) {
        if let SamplingContentBlock::ToolUse { id, name, .. } = block {
            let schema = schemas
                .get(name)
                .ok_or(SamplingToolLoopError::UnknownTool)?;
            let minimum = minimum_result_bytes(bounded_wire(id, ceiling)?, schema.output.is_some());
            free.bytes = free
                .bytes
                .checked_sub(minimum)
                .ok_or(SamplingToolLoopError::ByteLimit)?;
            free.entries = free
                .entries
                .checked_sub(minimum_result_fields(schema.output.is_some()))
                .ok_or(SamplingToolLoopError::StructureLimit)?;
            minimums.push(minimum);
        }
    }
    Ok(ResultBudget {
        capacity,
        minimums,
        free,
    })
}

fn wire_error(
    error: RawJsonAdmissionError,
    invalid: SamplingToolLoopError,
) -> SamplingToolLoopError {
    match error {
        RawJsonAdmissionError::DocumentTooLarge => SamplingToolLoopError::ByteLimit,
        RawJsonAdmissionError::TooManyContainerEntries
        | RawJsonAdmissionError::TooManyNumberBytes => SamplingToolLoopError::StructureLimit,
        _ => invalid,
    }
}

fn result_wire_error(error: RawJsonAdmissionError) -> SamplingToolLoopError {
    wire_error(error, SamplingToolLoopError::InvalidToolResults)
}

fn wire_usage(value: &impl Serialize, max: usize) -> Result<RawJsonUsage, SamplingToolLoopError> {
    crate::jsonrpc::measure_admitted_value(value, max, 0)
        .map_err(|error| wire_error(error, SamplingToolLoopError::InvalidRequest))
}

// Never serialize an unbounded intermediate String just to measure its size.
fn bounded_wire(value: &impl Serialize, max: usize) -> Result<usize, SamplingToolLoopError> {
    wire_usage(value, max).map(|usage| usage.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> FinalEmbeddedCreateMessageParams {
        serde_json::from_value(json!({
            "messages":[{"role":"user","content":{"type":"text","text":"weather"}}],
            "maxTokens":100,
            "tools":[{"name":"weather","inputSchema":{"type":"object",
                "properties":{"city":{"type":"string"}},"required":["city"]}}],
            "metadata":{"private":"keep"}
        }))
        .unwrap()
    }
    fn response(content: Value) -> FinalCreateMessageResult {
        serde_json::from_value(json!({"role":"assistant","model":"model","content":content}))
            .unwrap()
    }
    fn call(id: &str) -> Value {
        json!({"type":"tool_use","id":id,"name":"weather","input":{"city":"Paris"}})
    }
    fn answer(id: &str) -> SamplingContentBlock {
        serde_json::from_value(json!({"type":"tool_result","toolUseId":id,
            "content":[{"type":"text","text":"sunny"}],"structuredContent":null}))
        .unwrap()
    }
    fn ready() -> SamplingToolLoop {
        SamplingToolLoop::new(request(), SamplingToolLoopLimits::default()).unwrap()
    }

    #[test]
    fn two_round_sampling_preserves_content_metadata_and_null() {
        let mut run = ready();
        let generated = response(json!([{"type":"text","text":"checking"},call("a"),call("b")]));
        let expected = generated.content.clone();
        assert_eq!(
            run.accept_response(generated).unwrap(),
            SamplingToolLoopStep::Tools { count: 2 }
        );
        assert!(run.request().is_none());
        assert_eq!(run.pending_tool_calls().count(), 2);
        run.submit_tool_results(vec![answer("b"), answer("a")])
            .unwrap();
        let next = run.request().unwrap();
        assert_eq!(next.messages[1].content, expected);
        assert_eq!(next.metadata.as_ref().unwrap()["private"], "keep");
        let wire = serde_json::to_value(next).unwrap();
        assert!(wire["messages"][2]["content"][0]["structuredContent"].is_null());
        assert!(
            wire["messages"][2]["content"][0]
                .get("structuredContent")
                .is_some()
        );
        let mut final_reply = response(json!({"type":"text","text":"done"}));
        final_reply.stop_reason = Some("futureProviderReason".to_owned());
        assert_eq!(
            run.accept_response(final_reply.clone()).unwrap(),
            SamplingToolLoopStep::Complete
        );
        assert_eq!(run.result(), Some(&final_reply));
        assert_eq!(run.round_count(), 2);
        assert!(run.request().is_none());
    }

    #[test]
    fn invalid_batch_exposes_no_partial_calls_and_keeps_request_unchanged() {
        for content in [
            json!([call("a"), call("a")]),
            json!([call("a"),{"type":"tool_use","id":"b","name":"unknown","input":{}}]),
            json!([call("a"),{"type":"tool_use","id":"b","name":"weather","input":{"city":7}}]),
        ] {
            let mut run = ready();
            let before = serde_json::to_value(run.request().unwrap()).unwrap();
            assert!(run.accept_response(response(content)).is_err());
            assert_eq!(
                serde_json::to_value(run.request().unwrap()).unwrap(),
                before
            );
            assert_eq!(run.pending_tool_calls().count(), 0);
            assert_eq!(run.round_count(), 0);
            assert_eq!(run.tool_call_count(), 0);
        }
    }

    #[test]
    fn wrong_results_are_atomic_and_correctable() {
        let mut run = ready();
        run.accept_response(response(json!([call("a"), call("b")])))
            .unwrap();
        for invalid in [
            vec![answer("a")],
            vec![answer("a"), answer("a")],
            vec![answer("a"), answer("foreign")],
            vec![
                answer("a"),
                serde_json::from_value(json!({"type":"text","text":"mixed"})).unwrap(),
            ],
        ] {
            assert_eq!(
                run.submit_tool_results(invalid),
                Err(SamplingToolLoopError::InvalidToolResults)
            );
            assert_eq!(run.pending_tool_calls().count(), 2);
            assert!(run.request().is_none());
        }
        run.submit_tool_results(vec![answer("b"), answer("a")])
            .unwrap();
        assert_eq!(
            run.accept_response(response(call("a"))),
            Err(SamplingToolLoopError::RepeatedToolId)
        );
    }

    #[test]
    fn typed_sampling_media_is_rechecked_before_each_transition() {
        use crate::common_types::ContentBlock;

        let media = json!({"type":"image","data":"YQ==","mimeType":"image/png"});
        let block: SamplingContentBlock = serde_json::from_value(media.clone()).unwrap();
        let mut invalid = block.clone();
        if let SamplingContentBlock::Image { mime_type, .. } = &mut invalid {
            *mime_type = "audio/wav".to_owned();
        }
        let mut initial = request();
        initial.messages[0].content = FinalSamplingMessageContent::Block(invalid.clone());
        assert_eq!(
            SamplingToolLoop::new(initial.clone(), SamplingToolLoopLimits::default()).unwrap_err(),
            SamplingToolLoopError::InvalidHistory
        );
        initial.messages[0].content = FinalSamplingMessageContent::Block(block);
        let mut run = SamplingToolLoop::new(initial, SamplingToolLoopLimits::default()).unwrap();
        let mut generated = response(call("a"));
        let before = serde_json::to_value(run.request().unwrap()).unwrap();
        generated.content = FinalSamplingMessageContent::Block(invalid);
        assert_eq!(
            run.accept_response(generated),
            Err(SamplingToolLoopError::InvalidResponse)
        );
        assert_eq!(
            serde_json::to_value(run.request().unwrap()).unwrap(),
            before
        );
        assert_eq!(run.round_count(), 0);
        run.accept_response(response(call("a"))).unwrap();
        let valid: SamplingContentBlock = serde_json::from_value(json!({
            "type":"tool_result","toolUseId":"a","content":[media]
        }))
        .unwrap();
        let mut bad = valid.clone();
        if let SamplingContentBlock::ToolResult { content, .. } = &mut bad
            && let ContentBlock::Image { data, .. } = &mut content[0]
        {
            *data = "Y?==".to_owned();
        }
        assert_eq!(
            run.validate_pending_tool_result("a", &bad),
            Err(SamplingToolLoopError::InvalidToolResults)
        );
        assert_eq!(
            run.submit_tool_results(vec![bad.clone()]),
            Err(SamplingToolLoopError::InvalidToolResults)
        );
        assert_eq!(run.pending_tool_calls().count(), 1);
        run.submit_tool_results(vec![valid]).unwrap();
        let mut history = run.request().unwrap().clone();
        history.messages[2].content = FinalSamplingMessageContent::Blocks(vec![bad]);
        assert_eq!(
            SamplingToolLoop::new(history, SamplingToolLoopLimits::default()).unwrap_err(),
            SamplingToolLoopError::InvalidToolResults
        );
        let reply = response(media);
        run.accept_response(reply.clone()).unwrap();
        assert_eq!(run.result(), Some(&reply));
    }

    #[test]
    fn max_tokens_is_checked_exactly_before_execution() {
        let limits = SamplingToolLoopLimits::default();
        assert_eq!(
            limits.with_max_tokens_per_call(0),
            Err(SamplingToolLoopError::InvalidLimits)
        );
        let capped = limits.with_max_tokens_per_call(100).unwrap();
        for (source, allowed, fits_default) in [
            ("-1", false, false),
            ("-0.0", false, false),
            ("0e1000", false, false),
            ("1", true, true),
            ("100.0", true, true),
            ("0.01e4", true, true),
            ("1010e-1", false, true),
            ("4294967295", false, true),
            ("4294967296", false, false),
            ("1e1000", false, false),
        ] {
            let mut params = request();
            params.max_tokens = source.parse().unwrap();
            for (policy, accepted) in [(capped, allowed), (limits, fits_default)] {
                let admitted = SamplingToolLoop::new(params.clone(), policy);
                if accepted {
                    let run = admitted.unwrap();
                    assert_eq!(run.request().unwrap().max_tokens.as_str(), source);
                } else {
                    assert_eq!(admitted.unwrap_err(), SamplingToolLoopError::TokenLimit);
                }
            }
        }
    }

    #[test]
    fn typed_sampling_priorities_are_checked_before_issue_or_execution() {
        let mut params = request();
        params.model_preferences = Some(crate::ModelPreferences {
            cost_priority: Some(0.0),
            speed_priority: Some(1.0),
            intelligence_priority: Some(0.5),
            ..Default::default()
        });
        params.validate_for_input_requests().unwrap();
        SamplingToolLoop::new(params.clone(), SamplingToolLoopLimits::default()).unwrap();
        for field in 0..4 {
            let mut edited = params.clone();
            let preferences = edited.model_preferences.as_mut().unwrap();
            match field {
                0 => preferences.cost_priority = Some(-f64::EPSILON),
                1 => preferences.speed_priority = Some(1.0 + f64::EPSILON),
                2 => preferences.intelligence_priority = Some(f64::NAN),
                _ => edited.temperature = Some(f64::INFINITY),
            }
            assert_eq!(
                edited.validate_for_input_requests(),
                Err(FinalInputResponseCorrelationError::InvalidInputRequest)
            );
            assert_eq!(
                SamplingToolLoop::new(edited, SamplingToolLoopLimits::default()).unwrap_err(),
                SamplingToolLoopError::InvalidRequest
            );
        }
    }

    #[test]
    fn sampling_offer_pins_compiled_schemas_without_disclosing_them() {
        let mut params = request();
        let schema = json!({
            "type":"object","required":["city"],
            "$defs":{"place":{"type":"string","pattern":"^Paris$"}},
            "properties":{"city":{"$ref":"#/$defs/place"}}
        });
        params.tools.as_mut().unwrap()[0].input_schema = schema;
        let issued = params.tool_offer().unwrap();
        assert_eq!(issued, params.tool_offer().unwrap());
        let diagnostic = format!("{issued:?}");
        assert!(!diagnostic.contains("Paris"));
        assert!(!diagnostic.contains("weather"));
        let answer = response(call("a"));
        answer.validate_for_input_responses(&issued).unwrap();

        let tool = &mut params.tools.as_mut().unwrap()[0];
        tool.input_schema["$defs"]["place"]["pattern"] = json!("^Lyon$");
        let changed = params.tool_offer().unwrap();
        assert_ne!(issued, changed);
        assert_eq!(
            answer.validate_for_input_responses(&changed),
            Err(FinalInputResponseCorrelationError::InvalidSamplingContent)
        );
        answer
            .validate_for_input_responses(&issued.clone())
            .unwrap();

        params.tools.as_mut().unwrap()[0].output_schema =
            Some(json!({"type":"object","required":"city"}));
        assert_eq!(
            params.tool_offer(),
            Err(FinalInputResponseCorrelationError::InvalidInputRequest)
        );
        assert_eq!(
            SamplingToolLoop::new(params, SamplingToolLoopLimits::default()).unwrap_err(),
            SamplingToolLoopError::InvalidSchema
        );
    }

    #[test]
    fn embedded_reply_checks_duplicates_and_depth_before_map_conversion() {
        let offer = request().tool_offer().unwrap();
        let with_extra = |key: &str, value| {
            let mut reply = response(json!({"type":"text","text":"ok"}));
            if let FinalSamplingMessageContent::Block(SamplingContentBlock::Text {
                additional,
                ..
            }) = &mut reply.content
            {
                additional.insert(key.to_owned(), value);
            }
            reply
        };
        let invalid = Err(FinalInputResponseCorrelationError::InvalidSamplingContent);
        // Converting the duplicate to a map would leave an ordinary text block.
        let duplicate = with_extra("text", json!("ok"));
        assert_eq!(duplicate.validate_for_input_responses(&offer), invalid);
        let valid = with_extra("example.org/text", json!("ok"));
        assert_eq!(valid.validate_for_input_responses(&offer), Ok(()));
        let shadow = with_extra("_meta", json!({}));
        assert_eq!(shadow.validate_for_input_responses(&offer), invalid);

        // Request, params, inputResponses, sampling answer and text block.
        let mut value = Value::Null;
        for _ in 5..crate::MAX_RAW_JSON_NESTING_DEPTH {
            value = Value::Array(vec![value]);
        }
        let exact = with_extra("example.org/depth", value.clone());
        let deeper = with_extra("example.org/depth", Value::Array(vec![value]));
        assert_eq!(exact.validate_for_input_responses(&offer), Ok(()));
        assert_eq!(deeper.validate_for_input_responses(&offer), invalid);
    }

    #[test]
    fn pending_result_depth_includes_the_successor_message() {
        let mut run = ready();
        run.accept_response(response(call("a"))).unwrap();
        // The actual path to this value has five containers, including
        // the tool-result block. A scalar adds no further nesting.
        let mut value = json!(42);
        for _ in 5..crate::jsonrpc::MAX_RAW_JSON_NESTING_DEPTH {
            value = Value::Array(vec![value]);
        }
        let result = |value| {
            let mut result = answer("a");
            if let SamplingContentBlock::ToolResult {
                structured_content, ..
            } = &mut result
            {
                *structured_content = Some(value);
            }
            result
        };
        let exact = result(value.clone());
        let too_deep = result(Value::Array(vec![value]));
        assert_eq!(
            run.validate_pending_tool_result("a", &too_deep),
            Err(SamplingToolLoopError::InvalidToolResults)
        );
        assert_eq!(
            run.submit_tool_results(vec![too_deep]),
            Err(SamplingToolLoopError::InvalidToolResults)
        );
        assert_eq!(run.pending_tool_calls().count(), 1);
        assert_eq!(run.round_count(), 1);
        assert_eq!(run.validate_pending_tool_result("a", &exact), Ok(()));
        run.submit_tool_results(vec![exact]).unwrap();
        assert_eq!(run.request().unwrap().messages.len(), 3);
    }

    #[test]
    fn typed_sampling_extensions_cannot_inject_absent_block_fields() {
        for (wire, field) in [
            (call("a"), "_meta"),
            (json!({"type":"text","text":"hello"}), "annotations"),
            (
                json!({"type":"image","data":"YQ==","mimeType":"image/png"}),
                "_meta",
            ),
            (
                json!({"type":"audio","data":"YQ==","mimeType":"audio/wav"}),
                "annotations",
            ),
        ] {
            let with_extra = |key: &str| {
                let mut block: SamplingContentBlock = serde_json::from_value(wire.clone()).unwrap();
                match &mut block {
                    SamplingContentBlock::ToolUse { additional, .. }
                    | SamplingContentBlock::Text { additional, .. }
                    | SamplingContentBlock::Image { additional, .. }
                    | SamplingContentBlock::Audio { additional, .. }
                    | SamplingContentBlock::ToolResult { additional, .. } => {
                        additional.insert(key.to_owned(), json!({}));
                    }
                }
                block
            };
            let mut forged = response(wire.clone());
            forged.content = FinalSamplingMessageContent::Block(with_extra(field));
            let mut run = ready();
            assert_eq!(
                run.accept_response(forged),
                Err(SamplingToolLoopError::InvalidResponse)
            );
            assert_eq!(run.round_count(), 0);
            assert_eq!(run.tool_call_count(), 0);
            assert_eq!(run.pending_tool_calls().count(), 0);
            let name = format!("example.org/{field}");
            let mut valid = response(wire.clone());
            valid.content = FinalSamplingMessageContent::Block(with_extra(&name));
            if wire["type"] == "tool_use" {
                run.accept_response(valid).unwrap();
                assert_eq!(run.pending_tool_calls().count(), 1);
                run.submit_tool_results(vec![answer("a")]).unwrap();
                let next = serde_json::to_value(run.request().unwrap()).unwrap();
                assert_eq!(next["messages"][1]["content"].get(&name), Some(&json!({})));
            } else {
                let mut history = request();
                history.messages[0].content = FinalSamplingMessageContent::Block(with_extra(field));
                assert_eq!(
                    SamplingToolLoop::new(history, SamplingToolLoopLimits::default()).unwrap_err(),
                    SamplingToolLoopError::InvalidHistory
                );
                run.accept_response(valid.clone()).unwrap();
                assert_eq!(run.result(), Some(&valid));
            }
        }
    }

    #[test]
    fn tool_result_extensions_cannot_replace_typed_members() {
        let extension = |name: &str, value| {
            let mut block: SamplingContentBlock = serde_json::from_value(json!({
                "type":"tool_result","toolUseId":"a","content":[]
            }))
            .unwrap();
            if let SamplingContentBlock::ToolResult { additional, .. } = &mut block {
                additional.insert(name.to_owned(), value);
            }
            block
        };
        for (key, value) in [
            ("isError", json!(true)),
            ("structuredContent", Value::Null),
            ("_meta", json!({"trace":"kept"})),
        ] {
            let mut run = ready();
            run.accept_response(response(call("a"))).unwrap();
            let shadow = extension(key, value.clone());
            assert_eq!(
                run.validate_pending_tool_result("a", &shadow),
                Err(SamplingToolLoopError::InvalidToolResults)
            );
            assert_eq!(
                run.submit_tool_results(vec![shadow.clone()]),
                Err(SamplingToolLoopError::InvalidToolResults)
            );
            assert_eq!(run.pending_tool_calls().count(), 1);
            let name = format!("example.org/{key}");
            let valid = extension(&name, value.clone());
            assert_eq!(run.validate_pending_tool_result("a", &valid), Ok(()));
            run.submit_tool_results(vec![valid]).unwrap();
            let mut initial = run.request().unwrap().clone();
            let wire = serde_json::to_value(&initial).unwrap();
            assert_eq!(wire["messages"][2]["content"][0].get(&name), Some(&value));
            SamplingToolLoop::new(initial.clone(), SamplingToolLoopLimits::default()).unwrap();
            initial.messages[2].content = FinalSamplingMessageContent::Blocks(vec![shadow]);
            assert_eq!(
                SamplingToolLoop::new(initial, SamplingToolLoopLimits::default()).unwrap_err(),
                SamplingToolLoopError::InvalidToolResults
            );
        }
    }

    #[test]
    fn out_of_order_results_use_each_calls_schema_and_keep_host_order() {
        let mut req = request();
        let tools = req.tools.as_mut().unwrap();
        tools[0].output_schema = Some(json!({"type":"string"}));
        let mut other = tools[0].clone();
        other.name = "forecast".to_owned();
        other.output_schema = Some(json!({"type":"integer"}));
        tools.push(other);

        let mut forecast = call("a");
        forecast["name"] = json!("forecast");
        let mut run = SamplingToolLoop::new(req, SamplingToolLoopLimits::default()).unwrap();
        run.accept_response(response(json!([call("z"), forecast])))
            .unwrap();
        let ids: Vec<_> = run
            .pending_tool_calls()
            .map(|block| match block {
                SamplingContentBlock::ToolUse { id, .. } => id.as_str(),
                _ => panic!("expected a pending tool call"),
            })
            .collect();
        assert_eq!(ids, ["z", "a"]);

        let result = |id: &str, output: Value| {
            serde_json::from_value(json!({
                "type":"tool_result", "toolUseId":id, "content":[], "structuredContent":output
            }))
            .unwrap()
        };
        let valid = result("a", json!(3));
        assert_eq!(run.validate_pending_tool_result("a", &valid), Ok(()));
        assert_eq!(
            run.validate_pending_tool_result("z", &valid),
            Err(SamplingToolLoopError::InvalidToolResults)
        );
        assert_eq!(
            run.validate_pending_tool_result("a", &result("a", json!("wrong"))),
            Err(SamplingToolLoopError::InvalidToolOutput)
        );
        assert_eq!(run.pending_tool_calls().count(), 2);
        assert_eq!(
            run.submit_tool_results(vec![result("a", json!("wrong")), result("z", json!(3))]),
            Err(SamplingToolLoopError::InvalidToolOutput)
        );
        run.submit_tool_results(vec![result("a", json!(3)), result("z", json!("sunny"))])
            .unwrap();
        assert_eq!(
            run.validate_pending_tool_result("a", &valid),
            Err(SamplingToolLoopError::WrongPhase)
        );
        let next = serde_json::to_value(run.request().unwrap()).unwrap();
        let results = &next["messages"][2]["content"];
        assert_eq!(results[0]["toolUseId"], "a");
        assert_eq!(results[1]["toolUseId"], "z");
    }

    #[test]
    fn round_and_call_limits_refuse_before_tool_execution() {
        for (limits, error) in [
            (
                SamplingToolLoopLimits::new(1, 10, 4096).unwrap(),
                SamplingToolLoopError::RoundLimit,
            ),
            (
                SamplingToolLoopLimits::new(3, 0, 4096).unwrap(),
                SamplingToolLoopError::ToolCallLimit,
            ),
        ] {
            let mut run = SamplingToolLoop::new(request(), limits).unwrap();
            assert_eq!(run.accept_response(response(call("a"))), Err(error));
            assert_eq!(run.pending_tool_calls().count(), 0);
            assert_eq!(run.round_count(), 0);
            run.accept_response(response(json!({"type":"text","text":"done"})))
                .unwrap();
        }
    }

    #[test]
    fn tool_choice_and_response_role_are_enforced() {
        for mode in ["none", "required"] {
            let mut req = request();
            req.tool_choice = Some(serde_json::from_value(json!({"mode":mode})).unwrap());
            let mut run = SamplingToolLoop::new(req, SamplingToolLoopLimits::default()).unwrap();
            let content = if mode == "none" {
                call("a")
            } else {
                json!({"type":"text","text":"no tool"})
            };
            assert_eq!(
                run.accept_response(response(content)),
                Err(SamplingToolLoopError::ToolChoiceViolation)
            );
        }
        let mut reply = response(call("a"));
        reply.role = Role::User;
        assert_eq!(
            ready().accept_response(reply),
            Err(SamplingToolLoopError::InvalidResponse)
        );
    }

    #[test]
    fn required_choice_rejects_exhausted_history_and_one_round_limits() {
        let mut history = ready();
        history.accept_response(response(call("old"))).unwrap();
        history.submit_tool_results(vec![answer("old")]).unwrap();
        let mut initial = history.request().unwrap().clone();
        initial.tool_choice = Some(serde_json::from_value(json!({"mode":"required"})).unwrap());
        for (rounds, tools, error) in [
            (2, 2, None),
            (1, 2, Some(SamplingToolLoopError::RoundLimit)),
            (2, 1, Some(SamplingToolLoopError::ToolCallLimit)),
        ] {
            let limits = SamplingToolLoopLimits::new(rounds, tools, 4096).unwrap();
            let result = SamplingToolLoop::new(initial.clone(), limits);
            if let Some(error) = error {
                assert_eq!(result.unwrap_err(), error);
                continue;
            }
            let mut run = result.unwrap();
            assert_eq!(run.tool_call_count(), 1);
            assert!(run.required_tool_result_bytes().is_some());
            run.accept_response(response(call("new"))).unwrap();
            run.submit_tool_results(vec![answer("new")]).unwrap();
            assert_eq!(run.required_tool_result_bytes(), None);
            assert_eq!(run.tool_call_count(), 2);
            assert_eq!(
                run.accept_response(response(json!({"type":"text","text":"done"}))),
                Ok(SamplingToolLoopStep::Complete)
            );
        }

        // Use the wire encoder as the oracle for short IDs, including DEL.
        let ids: Vec<_> = (0..=127_u8)
            .map(|byte| char::from(byte).to_string())
            .filter(|id| serde_json::to_vec(id).unwrap().len() == 3)
            .collect();
        let (last, partial) = ids.split_last().unwrap();
        for (used, next_id) in [(ids.as_slice(), "aa"), (partial, last.as_str())] {
            let mut history = ready();
            let calls = used.iter().map(|id| call(id)).collect();
            history
                .accept_response(response(Value::Array(calls)))
                .unwrap();
            history
                .submit_tool_results(used.iter().map(|id| answer(id)).collect())
                .unwrap();
            let mut request = history.request().unwrap().clone();
            request.tool_choice = initial.tool_choice.clone();
            let run = SamplingToolLoop::new(request, SamplingToolLoopLimits::default()).unwrap();
            let smallest = json!({"type":"tool_result","toolUseId":next_id,"content":[]});
            assert_eq!(
                run.required_tool_result_bytes(),
                Some(serde_json::to_vec(&smallest).unwrap().len())
            );
        }
    }

    #[test]
    fn mandatory_and_pending_calls_reserve_successor_entries() {
        fn entries(value: &Value) -> usize {
            match value {
                Value::Array(a) => a.len() + a.iter().map(entries).sum::<usize>(),
                Value::Object(o) => o.len() + o.values().map(entries).sum::<usize>(),
                _ => 0,
            }
        }

        let use_tool = json!({"type":"tool_use","id":"a","name":"weather","input":{}});
        let result = json!({"type":"tool_result","toolUseId":"a","content":[]});
        let mut initial = serde_json::to_value(request()).unwrap();
        initial["toolChoice"] = json!({"mode":"required"});
        initial["tools"][0]["inputSchema"] = json!({"type":"object"});
        initial["metadata"]["pad"] = json!([]);
        let mut expected = initial.clone();
        expected["toolChoice"]["mode"] = json!("auto");
        let messages = expected["messages"].as_array_mut().unwrap();
        messages.push(json!({"role":"assistant","content":use_tool}));
        messages.push(json!({"role":"user","content":[result]}));
        let room = MAX_RAW_JSON_CONTAINER_ENTRIES - entries(&expected);
        for extra in [0, 1] {
            initial["metadata"]["pad"] = Value::Array(vec![Value::Null; room + extra]);
            let limits = SamplingToolLoopLimits::default();
            let required =
                SamplingToolLoop::new(serde_json::from_value(initial.clone()).unwrap(), limits);
            if extra == 0 {
                let mut run = required.unwrap();
                run.accept_response(response(use_tool.clone())).unwrap();
                run.submit_tool_results(vec![serde_json::from_value(result.clone()).unwrap()])
                    .unwrap();
                expected["metadata"] = initial["metadata"].clone();
                assert_eq!(
                    serde_json::to_value(run.request().unwrap()).unwrap(),
                    expected
                );
            } else {
                assert_eq!(required.unwrap_err(), SamplingToolLoopError::StructureLimit);
                let mut auto = initial.clone();
                auto["toolChoice"]["mode"] = json!("auto");
                let mut run =
                    SamplingToolLoop::new(serde_json::from_value(auto.clone()).unwrap(), limits)
                        .unwrap();
                assert_eq!(
                    run.accept_response(response(use_tool.clone())),
                    Err(SamplingToolLoopError::StructureLimit)
                );
                assert_eq!(run.round_count(), 0);
                assert_eq!(run.pending_tool_calls().count(), 0);
                assert_eq!(serde_json::to_value(run.request().unwrap()).unwrap(), auto);
                run.accept_response(response(json!({"type":"text","text":"done"})))
                    .unwrap();
            }
        }
    }

    #[test]
    fn aggregate_result_admission_is_order_independent_and_correctable() {
        let large = |id: &str| {
            let mut result = answer(id);
            if let SamplingContentBlock::ToolResult {
                structured_content, ..
            } = &mut result
            {
                *structured_content = Some(Value::Array(vec![Value::Null; 50_000]));
            }
            result
        };
        for [first, second] in [["a", "b"], ["b", "a"]] {
            let mut run = ready();
            run.accept_response(response(json!([call("a"), call("b"), call("c")])))
                .unwrap();
            let accepted = large(first);
            let excess = large(second);
            run.validate_pending_tool_result(second, &excess).unwrap();
            {
                let mut batch = run.pending_tool_result_batch().unwrap();
                batch.accept(first, &accepted).unwrap();
                assert_eq!(
                    batch.accept(first, &accepted),
                    Err(SamplingToolLoopError::InvalidToolResults)
                );
                assert_eq!(
                    batch.accept(second, &excess),
                    Err(SamplingToolLoopError::StructureLimit)
                );
                batch.accept(second, &answer(second)).unwrap();
                batch.accept("c", &answer("c")).unwrap();
            }
            assert_eq!(
                run.submit_tool_results(vec![accepted.clone(), excess, answer("c")]),
                Err(SamplingToolLoopError::StructureLimit)
            );
            assert_eq!(run.pending_tool_calls().count(), 3);
            run.submit_tool_results(vec![accepted, answer(second), answer("c")])
                .unwrap();
            let next = serde_json::to_value(run.request().unwrap()).unwrap();
            assert_eq!(next["messages"][2]["content"][0]["toolUseId"], first);
        }
    }

    #[test]
    fn required_choice_needs_room_for_the_smallest_successor() {
        for output in [false, true] {
            let mut initial = request();
            initial.tool_choice = Some(serde_json::from_value(json!({"mode":"required"})).unwrap());
            let tool = &mut initial.tools.as_mut().unwrap()[0];
            tool.name = r#"x"雪"#.to_owned();
            tool.input_schema = json!({"type":"object"});
            tool.output_schema = output.then(|| json!({"type":"object"}));
            let use_tool = json!({"type":"tool_use","id":"a","name":tool.name,"input":{}});
            let mut result = json!({"type":"tool_result","toolUseId":"a","content":[]});
            if output {
                result["isError"] = json!(true);
                // A cheaper result cannot help if its call cannot fit.
                let mut alternative = tool.clone();
                alternative.name = "a".repeat(48);
                alternative.output_schema = None;
                initial.tools.as_mut().unwrap().push(alternative);
            }
            let mut expected = serde_json::to_value(&initial).unwrap();
            expected["toolChoice"]["mode"] = json!("auto");
            let messages = expected["messages"].as_array_mut().unwrap();
            messages.push(json!({"role":"assistant","content":use_tool}));
            messages.push(json!({"role":"user","content":[result]}));
            let exact = serde_json::to_vec(&expected).unwrap().len();
            for maximum in [exact, exact - 1] {
                let limits = SamplingToolLoopLimits::new(2, 1, maximum).unwrap();
                let admitted = SamplingToolLoop::new(initial.clone(), limits);
                if maximum < exact {
                    assert_eq!(admitted.unwrap_err(), SamplingToolLoopError::ByteLimit);
                    continue;
                }
                let mut run = admitted.unwrap();
                assert_eq!(
                    run.required_tool_result_bytes(),
                    Some(serde_json::to_vec(&result).unwrap().len())
                );
                run.accept_response(response(use_tool.clone())).unwrap();
                run.submit_tool_results(vec![serde_json::from_value(result.clone()).unwrap()])
                    .unwrap();
                assert_eq!(
                    serde_json::to_value(run.request().unwrap()).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn result_capacity_includes_framing_escaped_ids_and_choice_transition() {
        let ids = [r#"z"雪"#, "a"];
        let results = ids.map(|id| {
            serde_json::from_value::<SamplingContentBlock>(
                json!({"type":"tool_result","toolUseId":id,"content":[]}),
            )
            .unwrap()
        });
        let sizes = results
            .each_ref()
            .map(|r| serde_json::to_vec(r).unwrap().len());
        let generated = response(json!([
            call(ids[0]), {"type":"text","text":"..."}, call(ids[1])
        ]));
        for required in [false, true] {
            let mut initial = request();
            if required {
                initial.tool_choice =
                    Some(serde_json::from_value(json!({"mode":"required"})).unwrap());
            }
            let mut baseline =
                SamplingToolLoop::new(initial.clone(), SamplingToolLoopLimits::default()).unwrap();
            baseline.accept_response(generated.clone()).unwrap();
            baseline.submit_tool_results(results.to_vec()).unwrap();
            let successor = serde_json::to_vec(baseline.request().unwrap()).unwrap();
            let exact = successor.len();
            for maximum in [exact, exact - 1] {
                let limits = SamplingToolLoopLimits::new(2, 2, maximum).unwrap();
                let mut run = SamplingToolLoop::new(initial.clone(), limits).unwrap();
                let step = run.accept_response(generated.clone());
                if maximum == exact {
                    assert_eq!(step, Ok(SamplingToolLoopStep::Tools { count: 2 }));
                    assert_eq!(
                        run.pending_tool_result_budget(),
                        Some((sizes.iter().sum(), sizes.as_slice()))
                    );
                    {
                        let mut batch = run.pending_tool_result_batch().unwrap();
                        assert_eq!(
                            batch.accept(ids[1], &answer(ids[1])),
                            Err(SamplingToolLoopError::ByteLimit)
                        );
                        batch.accept(ids[1], &results[1]).unwrap();
                        batch.accept(ids[0], &results[0]).unwrap();
                    }
                    run.submit_tool_results(results.to_vec()).unwrap();
                    assert_eq!(
                        serde_json::to_vec(run.request().unwrap()).unwrap(),
                        successor
                    );
                } else {
                    assert_eq!(step, Err(SamplingToolLoopError::ByteLimit));
                    assert_eq!(
                        serde_json::to_value(run.request().unwrap()).unwrap(),
                        serde_json::to_value(&initial).unwrap()
                    );
                    assert_eq!(run.round_count(), 0);
                    assert_eq!(run.tool_call_count(), 0);
                    assert_eq!(run.pending_tool_calls().count(), 0);
                }
                assert!(run.pending_tool_result_budget().is_none());
            }
        }
    }

    #[test]
    fn required_tool_choice_is_satisfied_only_by_a_completed_batch() {
        let mut req = request();
        req.tool_choice = Some(serde_json::from_value(json!({"mode":"required"})).unwrap());
        let limits = SamplingToolLoopLimits::new(2, 1, 4096).unwrap();
        let mut run = SamplingToolLoop::new(req, limits).unwrap();
        let final_reply = response(json!({"type":"text","text":"sunny"}));

        assert_eq!(
            run.accept_response(final_reply.clone()),
            Err(SamplingToolLoopError::ToolChoiceViolation)
        );
        assert_eq!(
            run.accept_response(response(call("weather-1"))),
            Ok(SamplingToolLoopStep::Tools { count: 1 })
        );
        assert_eq!(
            run.submit_tool_results(vec![answer("foreign")]),
            Err(SamplingToolLoopError::InvalidToolResults)
        );
        assert!(run.request().is_none());
        run.submit_tool_results(vec![answer("weather-1")]).unwrap();
        let follow_up = run.request().unwrap();
        assert_eq!(choice(follow_up), Some(FinalToolChoiceMode::Auto));
        assert_eq!(
            serde_json::to_value(follow_up).unwrap()["toolChoice"]["mode"],
            "auto"
        );
        assert_eq!(
            run.accept_response(final_reply),
            Ok(SamplingToolLoopStep::Complete)
        );
        assert_eq!(run.round_count(), 2);
        assert_eq!(run.tool_call_count(), 1);
    }

    #[test]
    fn output_schema_is_enforced_but_error_results_remain_deliverable() {
        let mut req = request();
        req.tools.as_mut().unwrap()[0].output_schema = Some(json!({"type":"number"}));
        let mut run = SamplingToolLoop::new(req, SamplingToolLoopLimits::default()).unwrap();
        run.accept_response(response(call("a"))).unwrap();
        assert_eq!(
            run.submit_tool_results(vec![answer("a")]),
            Err(SamplingToolLoopError::InvalidToolOutput)
        );
        let mut error = json!({"type":"tool_result","toolUseId":"a","content":[],"isError":true});
        for value in [Value::Null, json!("wrong")] {
            error["structuredContent"] = value;
            let malformed = serde_json::from_value(error.clone()).unwrap();
            assert_eq!(
                run.validate_pending_tool_result("a", &malformed),
                Err(SamplingToolLoopError::InvalidToolOutput)
            );
            assert_eq!(
                run.submit_tool_results(vec![malformed]),
                Err(SamplingToolLoopError::InvalidToolOutput)
            );
            assert_eq!(run.pending_tool_calls().count(), 1);
        }
        error["structuredContent"] = json!(7);
        let valid = serde_json::from_value(error.clone()).unwrap();
        run.validate_pending_tool_result("a", &valid).unwrap();
        error.as_object_mut().unwrap().remove("structuredContent");
        run.submit_tool_results(vec![serde_json::from_value(error).unwrap()])
            .unwrap();
        run.request()
            .unwrap()
            .validate_for_input_requests()
            .unwrap();
    }

    #[test]
    fn embedded_history_correlates_complete_tool_batches() {
        let mut wire = serde_json::to_value(request()).unwrap();
        wire["tools"][0]["outputSchema"] = json!({"type":"string"});
        wire["tools"].as_array_mut().unwrap().push(json!({
            "name":"count","inputSchema":{"type":"object"},"outputSchema":{"type":"integer"}
        }));
        wire["messages"] = json!([
            {"role":"assistant","content":[
                call("prior-weather"),
                {"type":"tool_use","name":"count","id":"prior-count","input":{}}
            ]},
            {"role":"user","content":[
                {"type":"tool_result","toolUseId":"prior-count","content":[],
                 "structuredContent":7},
                {"type":"tool_result","toolUseId":"prior-weather","content":[],
                 "structuredContent":"sunny","_meta":{"example.org/cache":true}}
            ]},
            {"role":"user","content":[]}
        ]);
        let params: FinalEmbeddedCreateMessageParams =
            serde_json::from_value(wire.clone()).unwrap();
        let offer = params.validate_for_input_requests().unwrap();
        assert_eq!(serde_json::to_value(&params).unwrap(), wire);
        assert!(!format!("{offer:?}").contains("prior-weather"));
        let restored = SamplingToolLoop::new(params, SamplingToolLoopLimits::default()).unwrap();
        assert_eq!(restored.tool_call_count(), 2);
        for id in ["prior-count", "prior-weather"] {
            assert_eq!(
                response(call(id)).validate_for_input_responses(&offer),
                Err(FinalInputResponseCorrelationError::InvalidSamplingContent)
            );
        }
        response(call("next"))
            .validate_for_input_responses(&offer)
            .unwrap();

        let results = &wire["messages"][1]["content"];
        for (pointer, replacement) in [
            ("/messages/0/role", json!("user")),
            ("/messages/1/role", json!("assistant")),
            ("/messages/0/content/0/name", json!("unknown")),
            ("/messages/0/content/0/input/city", json!(7)),
            ("/messages/0/content/1/id", json!("prior-weather")),
            ("/messages/1/content/0/toolUseId", json!("foreign")),
            ("/messages/1/content/0/structuredContent", json!("7")),
            ("/messages/1/content/1", results[0].clone()),
            (
                "/messages/1/content/1",
                json!({"type":"text","text":"later"}),
            ),
            ("/messages/1/content", json!([results[0]])),
        ] {
            let mut invalid = wire.clone();
            *invalid.pointer_mut(pointer).unwrap() = replacement;
            let edited: FinalEmbeddedCreateMessageParams = serde_json::from_value(invalid).unwrap();
            assert_eq!(
                edited.validate_for_input_requests(),
                Err(FinalInputResponseCorrelationError::InvalidInputRequest),
                "{pointer}"
            );
            assert!(SamplingToolLoop::new(edited, SamplingToolLoopLimits::default()).is_err());
        }
        wire["toolChoice"] = json!({"mode":"none"});
        let disabled: FinalEmbeddedCreateMessageParams = serde_json::from_value(wire).unwrap();
        let offer = disabled.validate_for_input_requests().unwrap();
        assert_eq!(
            response(call("next")).validate_for_input_responses(&offer),
            Err(FinalInputResponseCorrelationError::InvalidSamplingContent)
        );
        response(json!({"type":"text","text":"done"}))
            .validate_for_input_responses(&offer)
            .unwrap();
    }

    #[test]
    fn initial_history_must_be_balanced_and_ids_cannot_be_replayed() {
        let mut first = ready();
        first.accept_response(response(call("a"))).unwrap();
        let unbalanced = first.request.as_ref().unwrap().clone();
        assert!(matches!(
            SamplingToolLoop::new(unbalanced, SamplingToolLoopLimits::default()),
            Err(SamplingToolLoopError::InvalidHistory)
        ));
        first.submit_tool_results(vec![answer("a")]).unwrap();
        let mut restored = SamplingToolLoop::new(
            first.request().unwrap().clone(),
            SamplingToolLoopLimits::default(),
        )
        .unwrap();
        assert_eq!(
            restored.accept_response(response(call("a"))),
            Err(SamplingToolLoopError::RepeatedToolId)
        );
    }

    #[test]
    fn cumulative_bytes_close_and_redacted_diagnostics() {
        let req = request();
        let bytes = serde_json::to_vec(&req).unwrap().len();
        let mut run =
            SamplingToolLoop::new(req, SamplingToolLoopLimits::new(4, 8, bytes).unwrap()).unwrap();
        assert_eq!(
            run.accept_response(response(call("private-id"))),
            Err(SamplingToolLoopError::ByteLimit)
        );
        assert_eq!(run.round_count(), 0);
        assert!(!format!("{run:?}").contains("private"));
        run.close();
        run.close();
        assert!(run.request().is_none());
        assert_eq!(
            run.accept_response(response(call("a"))),
            Err(SamplingToolLoopError::Closed)
        );
        assert_eq!(
            run.submit_tool_results(vec![answer("a")]),
            Err(SamplingToolLoopError::Closed)
        );
    }
}
