//! Operation-owned asynchronous input for authenticated core MRTR calls.
//!
//! Native HTTP owns continuation admission, request-state and response-key
//! checks, fresh request IDs and cumulative round/input limits. This bridge
//! keeps host callbacks inside the original managed grant and deadline.

use std::collections::HashMap;
use std::future::poll_fn;
use std::task::Poll;
use std::time::{Duration, Instant};

use asupersync::Cx;
use fastmcp_core::{McpError, McpRequestCancellation};
use fastmcp_protocol::{CoreResult, FinalCoreResult, InputRequiredResult};
use serde_json::Value;

use super::callbacks::CallbackBoundary;
use super::{Call, CallResult, ManagedHttpClient, ManagedHttpClientError, OAuthSessionError};
use crate::http_executor::{ClientHttpConnectionError, ModernHttpMrtrError};
use crate::sse::SseLimits;
use crate::{
    HttpClient, HttpClientError, MrtrResponderFuture, catch_client_callback_unwind,
};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SSE_LINES: usize = 65_536;

type Responder<'a> = &'a mut (
    dyn for<'cx> FnMut(&'cx Cx, &'cx InputRequiredResult) -> MrtrResponderFuture<'cx>
        + Send
        + 'a
);

enum Method<'a> {
    Tool(&'a str, Value),
    #[cfg(feature = "tasks")]
    TaskTool(&'a str, Value),
    Read(&'a str),
    Prompt(&'a str, HashMap<String, String>),
}

pub(super) struct Request<'a> {
    method: Method<'a>,
    deadline: Instant,
    limits: SseLimits,
    response_bytes: usize,
    respond: Responder<'a>,
}

impl<'a> Request<'a> {
    fn new(
        method: Method<'a>,
        deadline: Instant,
        limits: SseLimits,
        response_bytes: usize,
        respond: Responder<'a>,
    ) -> Result<Self, ManagedHttpClientError> {
        if !(1..=MAX_RESPONSE_BYTES).contains(&response_bytes)
            || limits.max_line_bytes() > MAX_RESPONSE_BYTES
            || limits.max_event_bytes() > MAX_RESPONSE_BYTES
            || limits.max_keepalive_lines() > MAX_SSE_LINES
            || limits.max_data_lines() > MAX_SSE_LINES
        {
            return Err(ManagedHttpClientError::InvalidPolicy);
        }
        Ok(Self {
            method,
            deadline,
            limits,
            response_bytes,
            respond,
        })
    }

    // Taken before token acquisition, not after discovery or the first POST.
    // The native driver additionally retains the exact wall-clock deadline.
    pub(super) fn remaining_timeout(
        &self,
        configured: Duration,
    ) -> Result<Duration, OAuthSessionError> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| remaining.min(configured))
            .ok_or(OAuthSessionError::TimedOut)
    }

    pub(super) async fn dispatch(
        self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        client: &mut HttpClient,
        boundary: &CallbackBoundary,
    ) -> Result<CallResult, HttpClientError> {
        boundary.check(cx).map_err(HttpClientError::CoreResult)?;
        let respond = guarded_responder(boundary.clone(), self.respond);
        let core = |result| CallResult::Core(Box::new(CoreResult::Final(result)));
        let result = match self.method {
            #[cfg(feature = "tasks")]
            Method::TaskTool(name, arguments) => {
                client
                    .call_tool_final_outcome_with_async_mrtr_retry(
                        cx,
                        cancellation,
                        self.deadline,
                        name,
                        arguments,
                        self.limits,
                        self.response_bytes,
                        respond,
                    )
                    .await
                    .map(|result| {
                        CallResult::Task(Box::new(super::tasks::TaskResult::Tool(Box::new(result))))
                    })
            }
            Method::Tool(name, arguments) => {
                client
                    .call_tool_with_async_mrtr_retry(
                        cx,
                        cancellation,
                        self.deadline,
                        name,
                        arguments,
                        self.limits,
                        self.response_bytes,
                        respond,
                    )
                    .await
                    .map(core)
            }
            Method::Read(uri) => {
                client
                    .read_resource_with_async_mrtr_retry(
                        cx,
                        cancellation,
                        self.deadline,
                        uri,
                        self.limits,
                        self.response_bytes,
                        respond,
                    )
                    .await
                    .map(core)
            }
            Method::Prompt(name, arguments) => {
                client
                    .get_prompt_with_async_mrtr_retry(
                        cx,
                        cancellation,
                        self.deadline,
                        name,
                        arguments,
                        self.limits,
                        self.response_bytes,
                        respond,
                    )
                    .await
                    .map(core)
            }
        };
        // A ready callback/native result cannot outrun closure or revocation
        // in the same poll. The outer guards retain the precise stop reason.
        boundary.check(cx).map_err(HttpClientError::CoreResult)?;
        result.map_err(|error| match error {
            HttpClientError::Connection(ClientHttpConnectionError::Mrtr(
                ModernHttpMrtrError::Driver(error),
            )) => HttpClientError::CoreResult(error),
            error => error,
        })
    }
}

fn responder_panicked() -> McpError {
    McpError::internal_error("Managed MRTR responder panicked; payload redacted")
}

fn guarded_responder<'a>(
    boundary: CallbackBoundary,
    respond: Responder<'a>,
) -> impl for<'cx> FnMut(&'cx Cx, &'cx InputRequiredResult) -> MrtrResponderFuture<'cx>
       + Send
       + 'a {
    move |cx, input| guarded_response(boundary.clone(), cx, input, &mut *respond)
}

fn guarded_response<'cx, A>(
    boundary: CallbackBoundary,
    cx: &'cx Cx,
    input: &'cx InputRequiredResult,
    respond: &mut A,
) -> MrtrResponderFuture<'cx>
where
    A: for<'input> FnMut(&'input Cx, &'input InputRequiredResult) -> MrtrResponderFuture<'input>
        + Send
        + ?Sized,
{
    // Constructing a future is itself host code. Recheck authority before its
    // first poll, including when construction closes the login or panics.
    let constructed = (|| {
        boundary.check(cx)?;
        let future = catch_client_callback_unwind(|| respond(cx, input));
        boundary.check(cx)?;
        future.map_err(|_| responder_panicked())
    })();
    Box::pin(async move {
        let mut future = constructed?;
        poll_fn(|task| {
            boundary.check(cx)?;
            let result = catch_client_callback_unwind(|| future.as_mut().poll(task));
            boundary.check(cx)?;
            match result {
                Ok(result) => result,
                Err(_) => Poll::Ready(Err(responder_panicked())),
            }
        })
        .await
    })
}

impl ManagedHttpClient {
    /// Calls a modern tool with a caller-owned asynchronous MRTR responder.
    ///
    /// Every round retains the original arguments, capability advertisement
    /// and grant. Native HTTP admits the complete input batch before invoking
    /// the responder and checks its exact response keys before continuation.
    /// Installed reverse handlers are not invoked by this operation.
    ///
    /// The earliest of the supplied absolute deadline, this client's operation
    /// timeout, caller budget and credential expiry bounds acquisition,
    /// discovery, all POSTs and pending host work. Cancellation or dropping the
    /// operation drops its responder and connection without replaying a call.
    /// The responder must be cancellation-correct and must not detach its work.
    /// Constructor and polling panics become redacted request errors.
    ///
    /// Response, SSE line and event limits must be at most 8 MiB; keepalive
    /// and data-line limits must be at most 65,536. Use explicit bounded
    /// SseLimits::with_data_lines. Tasks results are not requested here.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_with_async_mrtr_retry<A>(
        &mut self,
        cx: &Cx,
        deadline: Instant,
        name: &str,
        arguments: Value,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.call_tool_with_async_mrtr_retry_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            deadline,
            name,
            arguments,
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    /// Uses one caller-supplied cancellation domain for the whole tool call.
    /// See [Self::call_tool_with_async_mrtr_retry] for the callback contract.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_with_async_mrtr_retry_with_cancellation<A>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: Value,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.perform_mrtr(
            cx,
            cancellation,
            deadline,
            Method::Tool(name, arguments),
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    /// Calls a Tasks-capable tool with an asynchronous MRTR responder.
    ///
    /// Requires explicit [Self::with_tasks] selection and fresh upstream Tasks
    /// admission. Initial input-required rounds use only this responder, then
    /// return the complete result or accepted Task without polling it or invoking
    /// installed reverse handlers. Continuations preserve the original arguments,
    /// Tasks advertisement, credential and absolute operation deadline.
    ///
    /// The callback, bounded-response and cancellation contract is the same as
    /// [Self::call_tool_with_async_mrtr_retry]. No creating call or uncertain
    /// continuation is replayed. Publish an accepted Task receipt before adopting
    /// it with [Self::task_driver_from_created] for a later managed drive.
    #[cfg(feature = "tasks")]
    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_final_outcome_with_async_mrtr_retry<A>(
        &mut self,
        cx: &Cx,
        deadline: Instant,
        name: &str,
        arguments: Value,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<crate::FinalToolCallOutcome, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.call_tool_final_outcome_with_async_mrtr_retry_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            deadline,
            name,
            arguments,
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    /// Retains one cancellation domain across acquisition, MRTR and Task creation.
    /// Every callback and the returned outcome remain inside the original grant.
    #[cfg(feature = "tasks")]
    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_final_outcome_with_async_mrtr_retry_with_cancellation<A>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: Value,
        limits: SseLimits,
        response_bytes: usize,
        mut respond: A,
    ) -> Result<crate::FinalToolCallOutcome, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.admit_tasks(cx, cancellation)?;
        let request = Request::new(
            Method::TaskTool(name, arguments),
            deadline,
            limits,
            response_bytes,
            &mut respond,
        )?;
        match self.perform_any(cx, cancellation, Call::Mrtr(request)).await? {
            CallResult::Task(result) => match *result {
                super::tasks::TaskResult::Tool(outcome) => Ok(*outcome),
                _ => Err(ManagedHttpClientError::InvalidPolicy),
            },
            _ => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }

    /// Reads a resource with the same whole-operation lifetime and host input
    /// contract as [Self::call_tool_with_async_mrtr_retry].
    #[allow(clippy::too_many_arguments)]
    pub async fn read_resource_with_async_mrtr_retry<A>(
        &mut self,
        cx: &Cx,
        deadline: Instant,
        uri: &str,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.read_resource_with_async_mrtr_retry_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            deadline,
            uri,
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    /// Retains the original URI and cancellation domain across resource rounds.
    #[allow(clippy::too_many_arguments)]
    pub async fn read_resource_with_async_mrtr_retry_with_cancellation<A>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        uri: &str,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.perform_mrtr(
            cx,
            cancellation,
            deadline,
            Method::Read(uri),
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    /// Gets a prompt with the same whole-operation lifetime and host input
    /// contract as [Self::call_tool_with_async_mrtr_retry].
    #[allow(clippy::too_many_arguments)]
    pub async fn get_prompt_with_async_mrtr_retry<A>(
        &mut self,
        cx: &Cx,
        deadline: Instant,
        name: &str,
        arguments: HashMap<String, String>,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.get_prompt_with_async_mrtr_retry_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            deadline,
            name,
            arguments,
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    /// Retains the original prompt arguments and cancellation domain per round.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_prompt_with_async_mrtr_retry_with_cancellation<A>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        name: &str,
        arguments: HashMap<String, String>,
        limits: SseLimits,
        response_bytes: usize,
        respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        self.perform_mrtr(
            cx,
            cancellation,
            deadline,
            Method::Prompt(name, arguments),
            limits,
            response_bytes,
            respond,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn perform_mrtr<A>(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        method: Method<'_>,
        limits: SseLimits,
        response_bytes: usize,
        mut respond: A,
    ) -> Result<FinalCoreResult, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        let request = Request::new(method, deadline, limits, response_bytes, &mut respond)?;
        match self.perform(cx, cancellation, Call::Mrtr(request)).await? {
            CoreResult::Final(result) => Ok(result),
            CoreResult::Legacy(_) => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }
}
