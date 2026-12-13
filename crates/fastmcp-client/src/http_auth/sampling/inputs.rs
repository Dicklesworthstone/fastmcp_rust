//! Resolve sampling-only MRTR challenges into exact, ordered response maps.
//!
//! Every descriptor, declared capability and initial sampling conversation is
//! admitted before the first host callback. Mixed roots/elicitation batches are
//! refused in full; this helper never silently ignores a sibling or invents an
//! answer for it. The host still owns model disclosure and tool consent.
//!
//! This produces the existing ManagedInputReply for explicit interaction
//! resumption. It does not send a POST, change the original request, copy or
//! replace requestState, or decide that a previous attempt may safely be retried.
//! ManagedInteraction::resume owns those checks and the exact opaque state.

/// Host-authorized mixed roots, elicitation and sampling input resolution.
pub mod mixed;

use std::fmt;

use asupersync::Cx;
use fastmcp_core::McpRequestCancellation;
use fastmcp_protocol::{
    CoreRequest, FINAL_CLIENT_CAPABILITIES_META_KEY, FinalCreateMessageResult,
    FinalEmbeddedCreateMessageParams, FinalEmbeddedInputKind, FinalEmbeddedInputRequest,
    FinalEmbeddedInputResponse, FinalInputResponses, InputRequiredResult, RequestId,
    exact_json_to_serde,
};

use super::{
    HostBounds, RunUsage, SamplingContentBlock, SamplingHost, SamplingHostError, SamplingHostFuture,
    SamplingRunError, SamplingRunLimits, SamplingToolLoop, charge_reserved_bytes, check, deadline,
    encoded_size, minimum_tokens, model_tokens, parallel::ParallelSamplingTools, run_counted,
    within,
};
use crate::http_auth::rpc::interaction::{
    ManagedInputReply, ManagedInteractionError, admit_embedded_input,
    normalize_embedded_input_context, validate_initial,
};

const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;

// Reserve the minimum encoded answer for every selected input before the
// first effect. A larger answer can spend only the unreserved bytes, so a
// later sibling never runs when even its smallest reply cannot fit.
struct ReplyBudget {
    remaining: usize,
    first: bool,
}

impl ReplyBudget {
    fn new(limit: usize) -> Self {
        // Both the limits constructor and the session owner require room for {}.
        Self {
            remaining: limit - 2,
            first: true,
        }
    }

    fn reserve(&mut self, key_bytes: usize, kind: FinalEmbeddedInputKind) -> Option<usize> {
        let minimum = match kind {
            FinalEmbeddedInputKind::Roots => br#"{"roots":[]}"#.len(),
            FinalEmbeddedInputKind::FormElicitation | FinalEmbeddedInputKind::UrlElicitation => {
                br#"{"action":"cancel"}"#.len()
            }
            // The tool loop requires an assistant response with at least one
            // block. A single empty text block needs no array or metadata.
            FinalEmbeddedInputKind::Sampling => {
                br#"{"role":"assistant","model":"","content":{"type":"text","text":""}}"#.len()
            }
        };
        let framing = 1 + usize::from(!self.first); // colon and optional comma
        self.remaining = self
            .remaining
            .checked_sub(key_bytes)?
            .checked_sub(framing + minimum)?;
        self.first = false;
        Some(minimum)
    }

    fn charge(
        &mut self,
        minimum: usize,
        answer: &impl serde::Serialize,
    ) -> Result<(), SamplingRunError> {
        charge_reserved_bytes(&mut self.remaining, minimum, answer).map(|_| ())
    }
}

/// Whole-challenge limits. Each individual conversation also retains `run`'s
/// own limits. Model calls, requested tokens, newly executed tools and encoded
/// tool-result bytes are charged across all siblings, never reset per input key.
#[derive(Clone, Copy, Debug)]
pub struct SamplingInputLimits {
    run: SamplingRunLimits,
    inputs: usize,
    model_rounds: usize,
    tool_calls: usize,
    input_bytes: usize,
    reply_bytes: usize,
}

impl SamplingInputLimits {
    pub fn new(
        run: SamplingRunLimits,
        inputs: usize,
        model_rounds: usize,
        tool_calls: usize,
        input_bytes: usize,
        reply_bytes: usize,
    ) -> Result<Self, SamplingInputError> {
        if inputs > 128
            || model_rounds > 1024
            || tool_calls > 4096
            || !(2..=MAX_BATCH_BYTES).contains(&input_bytes)
            || !(2..=MAX_BATCH_BYTES).contains(&reply_bytes)
        {
            return Err(SamplingInputError::InvalidLimits);
        }
        Ok(Self {
            run,
            inputs,
            model_rounds,
            tool_calls,
            input_bytes,
            reply_bytes,
        })
    }
}

impl Default for SamplingInputLimits {
    fn default() -> Self {
        Self {
            run: SamplingRunLimits::default(),
            inputs: 8,
            model_rounds: 64,
            tool_calls: 256,
            input_bytes: 4 * 1024 * 1024,
            reply_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Fixed diagnostics never retain a server-assigned key, requestState, model
/// request, result, schema, or host/provider error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SamplingInputError {
    InvalidLimits,
    InvalidRequestId,
    InvalidRequest,
    InvalidInput,
    UnsupportedInput,
    CapabilityNotAdvertised,
    InputLimit,
    InputByteLimit,
    ReplyByteLimit,
    ModelRoundLimit,
    ToolCallLimit,
    ToolResultByteLimit,
    Run(SamplingRunError),
}

impl fmt::Display for SamplingInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sampling input resolution: {self:?}")
    }
}
impl std::error::Error for SamplingInputError {}
impl From<SamplingRunError> for SamplingInputError {
    fn from(error: SamplingRunError) -> Self {
        Self::Run(error)
    }
}

/// Resolves all sampling descriptors in one consumed input-required result.
///
/// Supply the SAME interaction's original CoreRequest, including the client
/// capabilities it actually declared. Base sampling support is required for
/// every sampling input; tools or toolChoice additionally require sampling.tools.
/// An unadvertised hard capability or malformed later descriptor refuses the
/// whole challenge before any model, approval or tool callback.
///
/// A peer's non-none includeContext without sampling.context is advisory. Its
/// effective request omits that hint, and one fixed diagnostic records the
/// deviation after the complete batch passes preflight. The retained raw input
/// remains unchanged for response validation; no model content or opaque state
/// is included in the diagnostic. The host reviews the effective request.
///
/// Server-assigned response keys and their order are retained exactly. Absent
/// inputRequests produces absent inputResponses; a present empty map produces
/// a present empty map. Neither case invokes the model or tool host. Every
/// result is checked against the original descriptor map before being returned.
///
/// The host supplies a fresh outer request ID. Its correlation history and
/// original requestState remain with ManagedInteraction::resume, which must
/// still admit the returned reply. This function does not gain network authority
/// from accepting that ID. Host effects already performed cannot be undone if
/// a later sibling fails, so failures return no partial reply and never retry.
///
/// `run.timeout` covers the entire challenge, including every sibling's model
/// rounds. Dropping the future retires all pending host work and retained replies.
pub async fn resolve_sampling_inputs<H: SamplingHost + ?Sized>(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    original: &CoreRequest,
    input: InputRequiredResult,
    request_id: RequestId,
    limits: SamplingInputLimits,
    host: &mut H,
) -> Result<ManagedInputReply, SamplingInputError> {
    request_id
        .validate()
        .map_err(|_| SamplingInputError::InvalidRequestId)?;
    validate_initial(original).map_err(|_| SamplingInputError::InvalidRequest)?;
    let original_params = original
        .encode_params()
        .map_err(|_| SamplingInputError::InvalidRequest)?
        .ok_or(SamplingInputError::InvalidRequest)?;
    let capabilities = &original_params["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY];
    let bounds = HostBounds::new(deadline(cx, cancellation, limits.run.timeout)?);
    let Some(map) = input.input_requests() else {
        check(cx, cancellation, bounds)?;
        return Ok(ManagedInputReply {
            request_id,
            input_responses: None,
        });
    };
    if map.members().len() > limits.inputs {
        return Err(SamplingInputError::InputLimit);
    }
    // At least one model call is necessary for every nonempty conversation.
    if map.members().len() > limits.model_rounds {
        return Err(SamplingInputError::ModelRoundLimit);
    }
    let mut requests = Vec::with_capacity(map.members().len());
    let mut input_bytes = 2_usize; // Braces, including the present-empty case.
    let mut replies = ReplyBudget::new(limits.reply_bytes);
    let mut model_rounds = 0;
    let mut budgeted = BatchHost::new(host, bounds, limits, &mut model_rounds);
    let mut context_ignored = false;
    for (index, member) in map.members().iter().enumerate() {
        check(cx, cancellation, bounds)?;
        // ExactJsonObject is the protocol's bounded, duplicate-aware input
        // boundary. Conversion of one descriptor is therefore independently
        // bounded even before this smaller aggregate policy is enforced.
        let value =
            exact_json_to_serde(&member.value).map_err(|_| SamplingInputError::InvalidInput)?;
        let key_bytes = encoded_size(&member.name, limits.input_bytes - input_bytes)
            .map_err(|_| SamplingInputError::InputByteLimit)?;
        let value_bytes = encoded_size(&value, limits.input_bytes - input_bytes)
            .map_err(|_| SamplingInputError::InputByteLimit)?;
        input_bytes = input_bytes
            .checked_add(key_bytes)
            .and_then(|n| n.checked_add(value_bytes))
            .and_then(|n| n.checked_add(1 + usize::from(index != 0)))
            .filter(|n| *n <= limits.input_bytes)
            .ok_or(SamplingInputError::InputByteLimit)?;
        let mut descriptor =
            admit_embedded_input(capabilities, value).map_err(|error| match error {
                ManagedInteractionError::CapabilityNotAdvertised => {
                    SamplingInputError::CapabilityNotAdvertised
                }
                _ => SamplingInputError::InvalidInput,
            })?;
        context_ignored |= normalize_embedded_input_context(capabilities, &mut descriptor);
        let FinalEmbeddedInputRequest::Sampling(request) = descriptor else {
            return Err(SamplingInputError::UnsupportedInput);
        };
        // Fully validate later siblings now, not after an earlier model/tool
        // effect. The executing runner performs the same admission independently.
        let conversation = SamplingToolLoop::new(request.clone(), limits.run.conversation)
            .map_err(SamplingRunError::from)?;
        let required = budgeted.reserve_input(&conversation)?;
        let minimum = replies
            .reserve(key_bytes, FinalEmbeddedInputKind::Sampling)
            .ok_or(SamplingInputError::ReplyByteLimit)?;
        requests.push((member.name.clone(), request, minimum, required));
    }
    check(cx, cancellation, bounds)?;
    if context_ignored {
        log::warn!("Ignoring sampling includeContext because sampling.context was not advertised");
    }
    let mut requested_tokens = 0;
    let mut tool_calls = 0;
    let mut result_bytes = 0;
    let mut usage = RunUsage {
        requested_tokens: &mut requested_tokens,
        tool_calls: &mut tool_calls,
        result_bytes: &mut result_bytes,
    };
    // The outer guard wakes pending work. The runner also checks the same
    // absolute deadline between callbacks that complete in a single poll.
    let outcome = within(cx, cancellation, bounds, async {
        let mut entries = Vec::with_capacity(requests.len());
        for (key, request, minimum, required) in requests {
            let response = budgeted
                .run_input(cx, cancellation, request, limits.run, required, &mut usage)
                .await?;
            replies.charge(minimum, &response)?;
            entries.push((key, FinalEmbeddedInputResponse::Sampling(response)));
        }
        Ok(entries)
    })
    .await;
    let entries = match outcome {
        Ok(entries) => entries,
        Err(error) => {
            // Host-budget refusals do not masquerade as provider failures. A
            // simultaneous timeout/cancellation still takes precedence.
            if matches!(
                error,
                SamplingRunError::Cancelled | SamplingRunError::TimedOut
            ) {
                return Err(error.into());
            }
            if let Some(refusal) = budgeted.refusal {
                return Err(refusal);
            }
            if error == SamplingRunError::ToolResultByteLimit {
                return Err(SamplingInputError::ReplyByteLimit);
            }
            return Err(error.into());
        }
    };
    let responses = FinalInputResponses::try_from_entries(entries)
        .map_err(|_| SamplingInputError::InvalidInput)?;
    responses
        .validate_against_input_required(&input)
        .map_err(|_| SamplingInputError::InvalidInput)?;
    check(cx, cancellation, bounds)?;
    Ok(ManagedInputReply {
        request_id,
        input_responses: Some(responses),
    })
}

struct BatchHost<'a, H: ?Sized> {
    host: &'a mut H,
    bounds: HostBounds<'a>,
    // Capacity excludes the minimum work for all inputs yet to start.
    models: usize,
    tokens: u64,
    model_rounds: &'a mut usize,
    tools: usize,
    result_bytes: usize,
    refusal: Option<SamplingInputError>,
}

impl<'a, H: SamplingHost + ?Sized> BatchHost<'a, H> {
    fn new(
        host: &'a mut H,
        bounds: HostBounds<'a>,
        limits: SamplingInputLimits,
        model_rounds: &'a mut usize,
    ) -> Self {
        Self {
            host,
            bounds,
            models: limits.model_rounds,
            tokens: limits.run.max_requested_tokens,
            model_rounds,
            tools: limits.tool_calls,
            result_bytes: limits.run.tool_result_bytes,
            refusal: None,
        }
    }

    // Every input needs a model response. Required tool choice also needs a
    // new tool, space for its result and a model round to consume the result.
    fn reserve_input(
        &mut self,
        conversation: &SamplingToolLoop,
    ) -> Result<Option<usize>, SamplingInputError> {
        let required = conversation.required_tool_result_bytes();
        self.models = self
            .models
            .checked_sub(1 + usize::from(required.is_some()))
            .ok_or(SamplingInputError::ModelRoundLimit)?;
        let request = conversation
            .request()
            .ok_or(SamplingInputError::InvalidInput)?;
        self.tokens = self
            .tokens
            .checked_sub(minimum_tokens(model_tokens(request)?, required))
            .ok_or(SamplingRunError::RequestedTokenLimit)?;
        if let Some(bytes) = required {
            self.tools = self
                .tools
                .checked_sub(1)
                .ok_or(SamplingInputError::ToolCallLimit)?;
            self.result_bytes = self
                .result_bytes
                .checked_sub(bytes)
                .ok_or(SamplingInputError::ToolResultByteLimit)?;
        }
        Ok(required)
    }

    async fn run_input(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        request: FinalEmbeddedCreateMessageParams,
        mut limits: SamplingRunLimits,
        required: Option<usize>,
        usage: &mut RunUsage<'_>,
    ) -> Result<FinalCreateMessageResult, SamplingRunError> {
        // Release just this input's reservations. Only actual callbacks and
        // results are charged to the session counters.
        self.tokens += minimum_tokens(model_tokens(&request)?, required);
        self.models += 1;
        if let Some(bytes) = required {
            self.models += 1;
            self.tools += 1;
            self.result_bytes += bytes;
        }
        limits.tool_result_bytes = self.result_bytes;
        limits.max_requested_tokens = self.tokens;
        let before_bytes = *usage.result_bytes;
        let before_tokens = *usage.requested_tokens;
        let result =
            run_counted(cx, cancellation, self.bounds, request, limits, self, usage).await;
        self.result_bytes -= *usage.result_bytes - before_bytes;
        self.tokens -= *usage.requested_tokens - before_tokens;
        if matches!(result, Err(SamplingRunError::ToolResultByteLimit)) {
            self.refusal = Some(SamplingInputError::ToolResultByteLimit);
        }
        result.map(|run| run.response)
    }
}

impl<H: SamplingHost + ?Sized> SamplingHost for BatchHost<'_, H> {
    fn sample<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        request: &'a FinalEmbeddedCreateMessageParams,
    ) -> SamplingHostFuture<'a, FinalCreateMessageResult> {
        if self.models == 0 {
            self.refusal = Some(SamplingInputError::ModelRoundLimit);
            return Box::pin(std::future::ready(Err(SamplingHostError::Failed)));
        }
        self.models -= 1;
        *self.model_rounds += 1;
        self.host.sample(cx, cancellation, request)
    }

    fn approve_tools<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        calls: &'a [SamplingContentBlock],
    ) -> SamplingHostFuture<'a, ()> {
        // A tool batch must fit in full and leave a model round to consume its
        // results before even the host approval callback can run.
        let refusal = if self.models == 0 {
            Some(SamplingInputError::ModelRoundLimit)
        } else if calls.len() > self.tools {
            Some(SamplingInputError::ToolCallLimit)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            self.refusal = Some(refusal);
            return Box::pin(std::future::ready(Err(SamplingHostError::Failed)));
        }
        // Reserve the full batch before either executor is selected. A failed
        // approval or execution ends this resolution. Usage counts only starts.
        self.tools -= calls.len();
        self.host.approve_tools(cx, cancellation, calls)
    }

    fn execute_tool<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        call: &'a SamplingContentBlock,
    ) -> SamplingHostFuture<'a, SamplingContentBlock> {
        self.host.execute_tool(cx, cancellation, call)
    }

    fn parallel_tools(&self) -> Option<ParallelSamplingTools<'_>> {
        self.host.parallel_tools()
    }
}
