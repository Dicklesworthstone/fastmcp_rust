//! Typed, host-authorized resolution of mixed final MRTR input batches.
//!
//! Roots, form/URL elicitation and sampling share one preflight, approval and
//! deadline. Sampling retains the existing tool-loop and whole-batch budgets.
//! This module neither sends a continuation nor treats a failed effect as a
//! retry signal. The original interaction still owns requestState and ID history.

/// Whole-interaction host budgets and cancellation-correct multi-round custody.
pub mod session;

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use asupersync::Cx;
use fastmcp_core::McpRequestCancellation;
use fastmcp_protocol::common_types::AbsoluteUri;
use fastmcp_protocol::{
    CoreRequest, FINAL_CLIENT_CAPABILITIES_META_KEY, FinalEmbeddedElicitationParams,
    FinalEmbeddedElicitationResult, FinalEmbeddedFormElicitationParams, FinalEmbeddedInputRequest,
    FinalEmbeddedInputResponse, FinalEmbeddedRootsListParams, FinalEmbeddedRootsListResult,
    FinalEmbeddedUrlElicitationParams, FinalInputResponseCorrelationError, FinalInputResponses,
    InputRequiredResult, RequestId, exact_json_to_serde,
};

use super::super::{
    HostBounds, RunUsage, SamplingHost, SamplingRunError, SamplingToolLoop, check, cooperate,
    deadline, encoded_size, within,
};
use super::{BatchHost, ReplyBudget, SamplingInputError, SamplingInputLimits};
use crate::http_auth::rpc::interaction::{
    ManagedInputReply, ManagedInteractionError, admit_embedded_input,
    normalize_embedded_input_context, validate_initial, validate_partial_responses,
};

/// No host error carries user input, model output, URLs or provider diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreInputHostError {
    Denied,
    Failed,
}

/// A borrowing, caller-owned host operation. No worker or runtime is created.
pub type CoreInputHostFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, CoreInputHostError>> + Send + 'a>>;

/// One immutable, preflighted effective descriptor, in its received map order.
/// The key is a correlation identity, not authority to access a resource.
/// Advisory sampling context is normalized before host approval; the original
/// interaction retains its unmodified wire descriptor and requestState.
pub struct CoreInputRequest {
    key: String,
    descriptor: FinalEmbeddedInputRequest,
    minimum_reply_bytes: usize,
    required_tool_result_bytes: Option<usize>,
    sampling_context_ignored: bool,
}
impl CoreInputRequest {
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn descriptor(&self) -> &FinalEmbeddedInputRequest {
        &self.descriptor
    }

    /// Whether a peer requested this-server or all-server sampling context
    /// without the original request advertising `sampling.context`.
    /// The effective descriptor omits that hint before approval and sampling.
    /// Absent hints and an explicit `"none"` do not produce this diagnostic.
    #[must_use]
    pub fn sampling_context_ignored(&self) -> bool {
        self.sampling_context_ignored
    }
}

/// The host supplies all disclosure, UI, model and tool authority. Approval is
/// for the complete selected batch and happens before its first input effect.
/// Each effect must still recheck revocable host authority at its own boundary.
///
/// Form decline/cancel and URL accept/decline/cancel are ordinary typed replies,
/// not host failures. URL acceptance means the host obtained navigation consent;
/// it does not assert that the external workflow completed. The framework never
/// opens that URL, invents roots, supplies default form values, or selects a model.
/// Futures must cooperate with cancellation and may not hide blocking work or
/// detached children. Host-owned allocations before return are outside the
/// framework's retained-reply bounds.
pub trait CoreInputHost: SamplingHost {
    fn approve_inputs<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        requests: &'a [CoreInputRequest],
    ) -> CoreInputHostFuture<'a, ()>;

    fn roots<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        request: &'a FinalEmbeddedRootsListParams,
    ) -> CoreInputHostFuture<'a, FinalEmbeddedRootsListResult>;

    fn form<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        request: &'a FinalEmbeddedFormElicitationParams,
    ) -> CoreInputHostFuture<'a, FinalEmbeddedElicitationResult>;

    fn url<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
        request: &'a FinalEmbeddedUrlElicitationParams,
    ) -> CoreInputHostFuture<'a, FinalEmbeddedElicitationResult>;
}

/// `sampling.inputs/input_bytes/reply_bytes` bound the entire mixed batch;
/// model/tool counters apply cumulatively to all sampling siblings. Roots and
/// submitted form fields are additionally bounded across all input responses.
#[derive(Clone, Copy, Debug)]
pub struct CoreInputLimits {
    sampling: SamplingInputLimits,
    roots: usize,
    form_fields: usize,
}
impl Default for CoreInputLimits {
    fn default() -> Self {
        Self {
            sampling: SamplingInputLimits::default(),
            roots: 256,
            form_fields: 256,
        }
    }
}
impl CoreInputLimits {
    pub fn new(
        sampling: SamplingInputLimits,
        roots: usize,
        form_fields: usize,
    ) -> Result<Self, CoreInputError> {
        if roots > 4096 || form_fields > 4096 {
            return Err(CoreInputError::InvalidLimits);
        }
        Ok(Self {
            sampling,
            roots,
            form_fields,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreInputStage {
    Approval,
    Roots,
    Form,
    Url,
}

/// Fixed diagnostics; failed batches return no accumulated answers. A failure
/// after a host effect cannot undo it and never authorizes automatic replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreInputError {
    InvalidLimits,
    InvalidRequest,
    InvalidInput,
    InvalidSelection,
    PartialStateRequired,
    CapabilityNotAdvertised,
    InputLimit,
    InputByteLimit,
    ReplyByteLimit,
    RootLimit,
    FormFieldLimit,
    InvalidResponse,
    InvalidFormContent,
    Host {
        stage: CoreInputStage,
        reason: CoreInputHostError,
    },
    Sampling(SamplingInputError),
}
impl fmt::Display for CoreInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "core input resolution: {self:?}")
    }
}
impl std::error::Error for CoreInputError {}
impl From<SamplingRunError> for CoreInputError {
    fn from(error: SamplingRunError) -> Self {
        Self::Sampling(error.into())
    }
}

/// Resolve one complete mixed challenge into the existing typed reply map.
///
/// All descriptors, advertised capabilities, sampling histories/tool schemas,
/// and form schemas are admitted before even the approval callback. Responses
/// retain exact keys and received order. Absence and a present-empty input map
/// remain distinct and invoke no host. Accepted form data is schema-validated;
/// declined/dismissed forms have no content. Roots must be structural file URIs.
/// Sampling context hints without the original request's `sampling.context`
/// grant are omitted from effective descriptors. Approval can observe each
/// ignored hint through `CoreInputRequest::sampling_context_ignored`.
///
/// Supply the interaction's original CoreRequest and a fresh request ID. This
/// helper does not own correlation history or requestState: the returned reply
/// must still pass `resume` on that SAME interaction. For machine OAuth, supply
/// its separate fresh discovery ID to the machine interaction's resume method.
/// Nothing is dispatched here. Host answers are ordinary owned Rust values;
/// this interface makes no heap-wide zeroization or durable-recovery claim.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_core_inputs<H: CoreInputHost + ?Sized>(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    original: &CoreRequest,
    input: InputRequiredResult,
    request_id: RequestId,
    limits: CoreInputLimits,
    host: &mut H,
) -> Result<ManagedInputReply, CoreInputError> {
    resolve_selection(
        cx,
        cancellation,
        original,
        input,
        request_id,
        limits,
        None,
        host,
        &mut session::CoreInputUsage::default(),
        None,
    )
    .await
}

/// Resolve only an explicitly selected nonempty set of input keys. Every
/// descriptor is still admitted before approval, but approval and callbacks
/// receive only the selection, in SERVER map order rather than caller order.
/// Omitted inputs perform no host work and consume no model/tool budget.
///
/// A proper subset requires a nonempty server requestState. Resume the SAME
/// interaction with `resume_partial`; do not assemble or alter continuation
/// state yourself. An all-key selection is also accepted without requestState.
/// Empty, duplicated, or unknown selections fail before host callbacks.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_selected_core_inputs<H: CoreInputHost + ?Sized>(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    original: &CoreRequest,
    input: InputRequiredResult,
    request_id: RequestId,
    limits: CoreInputLimits,
    keys: &[&str],
    host: &mut H,
) -> Result<ManagedInputReply, CoreInputError> {
    resolve_selection(
        cx,
        cancellation,
        original,
        input,
        request_id,
        limits,
        Some(keys),
        host,
        &mut session::CoreInputUsage::default(),
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_selection<H: CoreInputHost + ?Sized>(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    original: &CoreRequest,
    input: InputRequiredResult,
    request_id: RequestId,
    limits: CoreInputLimits,
    keys: Option<&[&str]>,
    host: &mut H,
    usage: &mut session::CoreInputUsage,
    session_bounds: Option<HostBounds<'_>>,
) -> Result<ManagedInputReply, CoreInputError> {
    request_id
        .validate()
        .map_err(|_| CoreInputError::InvalidRequest)?;
    validate_initial(original).map_err(|_| CoreInputError::InvalidRequest)?;
    let bounds = match session_bounds {
        Some(bounds) => bounds,
        None => HostBounds::new(deadline(cx, cancellation, limits.sampling.run.timeout)?),
    };
    if let Some(keys) = keys {
        let map = input
            .input_requests()
            .ok_or(CoreInputError::InvalidSelection)?;
        if keys.is_empty()
            || keys.len() > limits.sampling.inputs
            || keys.len() > map.members().len()
        {
            return Err(CoreInputError::InvalidSelection);
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) || map.get(key).is_none() {
                return Err(CoreInputError::InvalidSelection);
            }
        }
        if keys.len() < map.members().len() && input.request_state().is_none_or(str::is_empty) {
            return Err(CoreInputError::PartialStateRequired);
        }
    }
    let Some(map) = input.input_requests() else {
        check(cx, cancellation, bounds)?;
        return Ok(ManagedInputReply {
            request_id,
            input_responses: None,
        });
    };
    // The whole challenge must fit, including descriptors the host omitted.
    // SamplingInputLimits caps inputs at the protocol ceiling of 128.
    if map.members().len() > limits.sampling.inputs {
        return Err(CoreInputError::InputLimit);
    }
    let params = original
        .encode_params()
        .map_err(|_| CoreInputError::InvalidRequest)?
        .ok_or(CoreInputError::InvalidRequest)?;
    let capabilities = &params["_meta"][FINAL_CLIENT_CAPABILITIES_META_KEY];
    let mut requests = Vec::with_capacity(map.members().len());
    let mut input_bytes = 2;
    let mut replies = ReplyBudget::new(limits.sampling.reply_bytes);
    let mut budgeted = BatchHost::new(host, bounds, limits.sampling, &mut usage.model_rounds);
    for (index, member) in map.members().iter().enumerate() {
        check(cx, cancellation, bounds)?;
        let value = exact_json_to_serde(&member.value).map_err(|_| CoreInputError::InvalidInput)?;
        let key_bytes = encoded_size(&member.name, limits.sampling.input_bytes)
            .map_err(|_| CoreInputError::InputByteLimit)?;
        let value_bytes = encoded_size(&value, limits.sampling.input_bytes)
            .map_err(|_| CoreInputError::InputByteLimit)?;
        input_bytes = member_bytes(
            input_bytes,
            key_bytes,
            value_bytes,
            index != 0,
            limits.sampling.input_bytes,
        )
        .ok_or(CoreInputError::InputByteLimit)?;
        let selected = keys.is_none_or(|keys| keys.contains(&member.name.as_str()));
        let mut descriptor =
            admit_embedded_input(capabilities, value).map_err(|error| match error {
                ManagedInteractionError::CapabilityNotAdvertised => {
                    CoreInputError::CapabilityNotAdvertised
                }
                _ => CoreInputError::InvalidInput,
            })?;
        let sampling_context_ignored =
            normalize_embedded_input_context(capabilities, &mut descriptor);
        let mut required_tool_result_bytes = None;
        if let FinalEmbeddedInputRequest::Sampling(request) = &descriptor {
            let conversation =
                SamplingToolLoop::new(request.clone(), limits.sampling.run.conversation)
                    .map_err(SamplingRunError::from)?;
            if selected {
                required_tool_result_bytes = budgeted
                    .reserve_input(&conversation)
                    .map_err(CoreInputError::Sampling)?;
            }
        }
        if selected {
            let minimum_reply_bytes = replies
                .reserve(key_bytes, descriptor.response_kind())
                .ok_or(CoreInputError::ReplyByteLimit)?;
            requests.push(CoreInputRequest {
                key: member.name.clone(),
                descriptor,
                minimum_reply_bytes,
                required_tool_result_bytes,
                sampling_context_ignored,
            });
        }
    }
    check(cx, cancellation, bounds)?;
    // Nest the typed result so the existing guard retains its cancellation and
    // deadline precedence without disguising input-specific errors as sampling.
    let entries = within(cx, cancellation, bounds, async {
        Ok(async {
            if !requests.is_empty() {
                usage.selected_inputs += requests.len();
                let approval = budgeted.host.approve_inputs(cx, cancellation, &requests);
                check(cx, cancellation, bounds)?;
                approval.await.map_err(|reason| CoreInputError::Host {
                    stage: CoreInputStage::Approval,
                    reason,
                })?;
            }
            let mut entries = Vec::with_capacity(requests.len());
            let mut roots = 0;
            let mut fields = 0;
            for request in &requests {
                cooperate(cx, cancellation, bounds).await?;
                let response = match &request.descriptor {
                    FinalEmbeddedInputRequest::Sampling(params) => {
                        let result = budgeted
                            .run_input(
                                cx,
                                cancellation,
                                params.clone(),
                                limits.sampling.run,
                                request.required_tool_result_bytes,
                                &mut RunUsage {
                                    requested_tokens: &mut usage.requested_tokens,
                                    tool_calls: &mut usage.tool_calls,
                                    result_bytes: &mut usage.tool_result_bytes,
                                },
                            )
                            .await;
                        let result = result.map_err(|error| {
                            if matches!(
                                error,
                                SamplingRunError::Cancelled | SamplingRunError::TimedOut
                            ) {
                                CoreInputError::from(error)
                            } else if let Some(refusal) = budgeted.refusal {
                                CoreInputError::Sampling(refusal)
                            } else {
                                CoreInputError::from(error)
                            }
                        })?;
                        FinalEmbeddedInputResponse::Sampling(result)
                    }
                    FinalEmbeddedInputRequest::Roots(params) => {
                        let pending = budgeted.host.roots(cx, cancellation, params);
                        check(cx, cancellation, bounds)?;
                        let result = pending.await.map_err(|reason| CoreInputError::Host {
                            stage: CoreInputStage::Roots,
                            reason,
                        })?;
                        roots = add_count(roots, result.roots.len(), limits.roots)
                            .ok_or(CoreInputError::RootLimit)?;
                        usage.roots += result.roots.len();
                        FinalEmbeddedInputResponse::Roots(result)
                    }
                    FinalEmbeddedInputRequest::Elicitation(
                        FinalEmbeddedElicitationParams::Form(params),
                    ) => {
                        let pending = budgeted.host.form(cx, cancellation, params);
                        check(cx, cancellation, bounds)?;
                        let result = pending.await.map_err(|reason| CoreInputError::Host {
                            stage: CoreInputStage::Form,
                            reason,
                        })?;
                        let count = result
                            .content
                            .as_ref()
                            .map_or(0, std::collections::BTreeMap::len);
                        fields = add_count(fields, count, limits.form_fields)
                            .ok_or(CoreInputError::FormFieldLimit)?;
                        usage.form_fields += count;
                        FinalEmbeddedInputResponse::Elicitation(result)
                    }
                    FinalEmbeddedInputRequest::Elicitation(
                        FinalEmbeddedElicitationParams::Url(params),
                    ) => {
                        let pending = budgeted.host.url(cx, cancellation, params);
                        check(cx, cancellation, bounds)?;
                        let result = pending.await.map_err(|reason| CoreInputError::Host {
                            stage: CoreInputStage::Url,
                            reason,
                        })?;
                        FinalEmbeddedInputResponse::Elicitation(result)
                    }
                };
                check(cx, cancellation, bounds)?;
                // Bound the reply before schema validation allocates a JSON
                // value. A serialization error need not be a byte overrun.
                replies
                    .charge(request.minimum_reply_bytes, &response)
                    .map_err(|error| match error {
                        SamplingRunError::ToolResultByteLimit => CoreInputError::ReplyByteLimit,
                        _ if matches!(
                            request.descriptor,
                            FinalEmbeddedInputRequest::Elicitation(
                                FinalEmbeddedElicitationParams::Form(_)
                            )
                        ) =>
                        {
                            CoreInputError::InvalidFormContent
                        }
                        _ => CoreInputError::InvalidResponse,
                    })?;
                validate_response(request, &response)?;
                check(cx, cancellation, bounds)?;
                entries.push((request.key.clone(), response));
            }
            Ok::<_, CoreInputError>(entries)
        }
        .await)
    })
    .await??;
    let responses = FinalInputResponses::try_from_entries(entries)
        .map_err(|_| CoreInputError::InvalidResponse)?;
    if keys.is_some() {
        validate_partial_responses(&input, &responses)
            .map_err(|_| CoreInputError::InvalidResponse)?;
    } else {
        responses
            .validate_against_input_required(&input)
            .map_err(|_| CoreInputError::InvalidResponse)?;
    }
    check(cx, cancellation, bounds)?;
    Ok(ManagedInputReply {
        request_id,
        input_responses: Some(responses),
    })
}

fn add_count(current: usize, added: usize, limit: usize) -> Option<usize> {
    current.checked_add(added).filter(|total| *total <= limit)
}
fn member_bytes(
    current: usize,
    key: usize,
    value: usize,
    comma: bool,
    limit: usize,
) -> Option<usize> {
    current
        .checked_add(key)?
        .checked_add(value)?
        .checked_add(1 + usize::from(comma))
        .filter(|total| *total <= limit)
}
fn validate_response(
    request: &CoreInputRequest,
    response: &FinalEmbeddedInputResponse,
) -> Result<(), CoreInputError> {
    request
        .descriptor
        .validate_response(response)
        .map_err(|error| match error {
            FinalInputResponseCorrelationError::InvalidFormContent => {
                CoreInputError::InvalidFormContent
            }
            _ => CoreInputError::InvalidResponse,
        })?;
    if let FinalEmbeddedInputResponse::Roots(result) = response {
        for root in &result.roots {
            let uri = AbsoluteUri::parse(root.uri.clone())
                .map_err(|_| CoreInputError::InvalidResponse)?;
            if !uri.has_scheme("file") {
                return Err(CoreInputError::InvalidResponse);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
