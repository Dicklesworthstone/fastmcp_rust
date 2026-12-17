//! One-shot custody of an eligible tool call before any bytes can escape.
//!
//! Publication evidence comes from the existing memory permit or native writer,
//! never from an error code or a guessed Task ID. Response parsing and owner
//! cancellation remain with the same connection's shared request executor.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use asupersync::Cx;
use fastmcp_core::runtime::CallerContextFuture;
use fastmcp_core::{McpError, McpRequestCancellation, McpResult};
use fastmcp_protocol::protocol_policy::ProtocolEra;
use fastmcp_protocol::{CoreRequest, JsonRpcRequest, RequestId};
use serde_json::Value;

use super::super::{MemoryClient, MemoryRequestEvent, MemoryRequestExecution, SubmissionAttempt};
use super::tool_outcome;
use crate::{FinalToolCallOutcome, RequestTimeoutPolicy};

/// Local evidence about one eligible tool call, not remote commit or rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalTaskSubmissionState {
    /// Bounded local validation completed; sending has not been polled.
    Prepared,
    /// This consumed attempt stopped before any possible publication.
    /// Another attempt still requires an explicit application decision.
    NotDispatched,
    /// Read the original execution, even if its reply preceded a failed flush.
    AwaitingResponse,
    /// Partial/full delivery may have occurred, but no complete admitted
    /// outcome was returned. A Task or other tool effect may already exist.
    DeliveryUnknown,
    /// The exact complete, input-required, or Task outcome reached the caller.
    Resolved,
}

/// A submission failure never establishes remote rollback after publication.
/// Debug and Display omit the underlying cause; inspect it explicitly when needed.
pub enum FinalTaskSubmissionError {
    /// The one-shot attempt cannot be sent or read in its current phase.
    InvalidState,
    /// The supplied client is not the connection that prepared this owner.
    /// This rejection leaves the original submission and connection untouched.
    DifferentClient,
    /// Local validation/admission failed, or an abandoned send accepted no bytes.
    NotDispatched(Box<McpError>),
    /// The tool may have created a Task or performed another effect. Reconcile
    /// through the application's declared idempotency contract; never retry
    /// automatically or invent a missing Task ID.
    TaskCreationDeliveryUnknown(Box<McpError>),
}

impl FinalTaskSubmissionError {
    /// Returns the underlying protocol, transport, or cancellation cause.
    #[must_use]
    pub fn cause(&self) -> Option<&McpError> {
        match self {
            Self::NotDispatched(cause) | Self::TaskCreationDeliveryUnknown(cause) => Some(cause),
            Self::InvalidState | Self::DifferentClient => None,
        }
    }
}

impl fmt::Display for FinalTaskSubmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidState => "Task submission is not in the required phase",
            Self::DifferentClient => "Task submission belongs to another client",
            Self::NotDispatched(_) => "Task-capable tool attempt stopped before publication",
            Self::TaskCreationDeliveryUnknown(_) =>
                "Task creation delivery is unknown; reconcile manually and do not repeat the tool attempt",
        })
    }
}

impl fmt::Debug for FinalTaskSubmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for FinalTaskSubmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause()
            .map(|cause| cause as &(dyn std::error::Error + 'static))
    }
}

/// Incremental request-local progress or the exact initial tool outcome.
#[derive(Debug)]
pub enum FinalTaskSubmissionEvent {
    /// An admitted notification belonging only to this creating request.
    Notification(JsonRpcRequest),
    /// Complete, input-required, and Task results retain their full typed data.
    /// Input-required resolves this initial exchange without an automatic MRTR
    /// continuation. A Task is not projected into synchronous tool completion.
    Result(Box<FinalToolCallOutcome>),
}

/// Non-Clone ownership established before a Tasks-capable call can be sent.
///
/// Prepare through [`MemoryClient::prepare_task_submission`]; the same API is
/// available on its [`crate::AsyncStdioClient`] alias. Send at most once, then
/// read incremental events through this exact connection. Application arguments,
/// including any application-defined idempotency key, are preserved unchanged.
/// Request IDs are correlation only, never idempotency keys.
///
/// Dropping an unpolled send leaves `Prepared`. Dropping a polled send consumes
/// the attempt. A zero-byte wait leaves `NotDispatched`. Possible publication
/// leaves `DeliveryUnknown` unless the executor already owns the matching final
/// response. In that case the state is `AwaitingResponse` and [`Self::next_event`]
/// can read it even if the interrupted flush closed the connection.
///
/// Dropping a read keeps `AwaitingResponse` and the same execution. The shared
/// receive driver retains partial frames, so a later read resumes observation
/// without sending the tool call again. Closing the owner or a failed read after
/// publication records `DeliveryUnknown`. Cleanup cancels only the live creating
/// request; it does not send `tasks/cancel` or roll back remote work.
///
/// This surface adds no automatic retries, MRTR continuations, polling, resume
/// persistence, process spawning, or background tasks. A returned Task can be
/// adopted using [`crate::FinalTaskHandle::from_created`]. Durable ID retention
/// remains an explicit application policy.
#[must_use = "send once, retain the outcome, and inspect delivery uncertainty"]
pub struct FinalTaskSubmission {
    owner: Arc<()>,
    parameters: Option<Value>,
    timeout_policy: RequestTimeoutPolicy,
    attempt: SubmissionAttempt,
    state: FinalTaskSubmissionState,
    cancellation: Option<McpRequestCancellation>,
    request_id: Option<RequestId>,
}

impl fmt::Debug for FinalTaskSubmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FinalTaskSubmission")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl MemoryClient {
    /// Prepares one owned Tasks-capable tool submission without I/O or ID
    /// allocation. Explicit Tasks opt-in and successful negotiation are required.
    /// The complete frame, including metadata, must fit the sender's limit.
    /// Sending checks the actual request ID again since it can grow in width
    /// while the submission is held. No preference is injected.
    pub fn prepare_task_submission(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<FinalTaskSubmission, FinalTaskSubmissionError> {
        self.prepare_task_submission_with_timeout_policy(name, arguments, self.timeout_policy)
    }

    /// Prepares a submission with response bounds no wider than this client's
    /// policy. Response clocks start at actual publication; pending send
    /// admission retains the existing separate finite bound and caller budget.
    pub fn prepare_task_submission_with_timeout_policy(
        &self,
        name: &str,
        arguments: Value,
        timeout_policy: RequestTimeoutPolicy,
    ) -> Result<FinalTaskSubmission, FinalTaskSubmissionError> {
        let parameters = serde_json::json!({"name": name, "arguments": arguments});
        let validate = || -> McpResult<()> {
            self.ensure_open()?;
            self.require_tasks()?;
            RequestTimeoutPolicy::new(
                timeout_policy.idle_timeout(),
                timeout_policy.absolute_timeout(),
            )?;
            if timeout_policy.idle_timeout() > self.timeout_policy.idle_timeout()
                || timeout_policy.absolute_timeout() > self.timeout_policy.absolute_timeout()
            {
                return Err(McpError::invalid_params(
                    "Task submission timeout exceeds the client policy",
                ));
            }
            let decorated = self.parameters_with_tasks(parameters.clone(), true)?;
            let _ = CoreRequest::decode(ProtocolEra::Modern2026, "tools/call", Some(&decorated))
                .map_err(|_| McpError::invalid_params("Invalid Task submission parameters"))?;
            let request = JsonRpcRequest::new("tools/call", Some(decorated), self.next_id);
            self.sender.check_request(&request)
        };
        validate().map_err(|error| FinalTaskSubmissionError::NotDispatched(Box::new(error)))?;
        Ok(FinalTaskSubmission {
            owner: Arc::clone(&self.owner),
            parameters: Some(parameters),
            timeout_policy,
            attempt: SubmissionAttempt::default(),
            state: FinalTaskSubmissionState::Prepared,
            cancellation: None,
            request_id: None,
        })
    }
}

impl FinalTaskSubmission {
    /// Returns the retained local delivery evidence, including after a send is dropped.
    #[must_use]
    pub const fn state(&self) -> FinalTaskSubmissionState {
        self.state
    }

    /// Returns the request's correlation ID once its execution is retained.
    /// Absence does not prove no bytes escaped, and this is never a Task ID.
    #[must_use]
    pub const fn request_id(&self) -> Option<&RequestId> {
        self.request_id.as_ref()
    }

    /// Sends this attempt once on its original connection. The explicit caller
    /// and token remain the execution's lifetime even when another caller later
    /// drives it. Success means the execution is available to [`Self::next_event`].
    /// A matching final response can win before the native flush completes.
    /// Check [`Self::state`] after dropping a polled send.
    pub fn send<'a>(
        &'a mut self,
        client: &'a mut MemoryClient,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
    ) -> impl Future<Output = Result<(), FinalTaskSubmissionError>> + Send + 'a {
        CallerContextFuture::new(cx, async move {
            self.ensure_client(client)?;
            if self.state != FinalTaskSubmissionState::Prepared {
                return Err(self.phase_error());
            }
            let parameters = self
                .parameters
                .take()
                .ok_or(FinalTaskSubmissionError::InvalidState)?;
            // This guard predates the awaited send. On abandonment, the inner
            // write future and its publication guard are destroyed first.
            let mut guard = SubmissionSendGuard {
                submission: self,
                cancellation,
            };
            let result = client
                .execute_core_admitted(
                    cx,
                    cancellation,
                    "tools/call",
                    parameters,
                    guard.submission.timeout_policy,
                    true,
                    Some(&mut guard.submission.attempt),
                )
                .await;
            match result {
                Ok(execution) => {
                    guard.retain(execution);
                    Ok(())
                }
                Err(error) => {
                    guard.interrupt();
                    match guard.submission.state {
                        FinalTaskSubmissionState::AwaitingResponse => Ok(()),
                        FinalTaskSubmissionState::DeliveryUnknown => Err(
                            FinalTaskSubmissionError::TaskCreationDeliveryUnknown(Box::new(error)),
                        ),
                        FinalTaskSubmissionState::NotDispatched => {
                            Err(FinalTaskSubmissionError::NotDispatched(Box::new(error)))
                        }
                        _ => Err(FinalTaskSubmissionError::InvalidState),
                    }
                }
            }
        })
    }

    /// Reads one event from the existing execution without repeating its send.
    /// A dropped read may be resumed through this same owner. The original
    /// cancellation token remains binding; an admitted terminal receipt wins
    /// cancellation according to the shared executor's existing election.
    pub fn next_event<'a>(
        &'a mut self,
        client: &'a mut MemoryClient,
        cx: &'a Cx,
    ) -> impl Future<Output = Result<Option<FinalTaskSubmissionEvent>, FinalTaskSubmissionError>>
    + Send
    + 'a {
        CallerContextFuture::new(cx, async move {
            self.ensure_client(client)?;
            if self.state == FinalTaskSubmissionState::Resolved {
                return Ok(None);
            }
            if self.state != FinalTaskSubmissionState::AwaitingResponse {
                return Err(self.phase_error());
            }
            let execution = self
                .attempt
                .execution
                .as_mut()
                .ok_or(FinalTaskSubmissionError::InvalidState)?;
            let cancellation = self
                .cancellation
                .as_ref()
                .ok_or(FinalTaskSubmissionError::InvalidState)?;
            let result = client.next_event(cx, cancellation, execution).await;
            match result {
                Ok(Some(MemoryRequestEvent::Notification(notification))) => {
                    Ok(Some(FinalTaskSubmissionEvent::Notification(notification)))
                }
                Ok(Some(MemoryRequestEvent::Result(result))) => match tool_outcome(*result) {
                    Ok(result) => {
                        self.attempt.execution.take();
                        self.cancellation.take();
                        self.state = FinalTaskSubmissionState::Resolved;
                        Ok(Some(FinalTaskSubmissionEvent::Result(Box::new(result))))
                    }
                    Err(error) => Err(self.fail_read(error)),
                },
                Ok(None) => Err(self.fail_read(McpError::internal_error(
                    "Task submission ended without a result",
                ))),
                Err(error) => Err(self.fail_read(error)),
            }
        })
    }

    /// Abandons local observation without remotely cancelling a created Task.
    /// The existing request owner queues any needed bounded cancellation; no
    /// I/O occurs here and the shared connection remains independently owned.
    pub fn close(&mut self) {
        self.parameters.take();
        self.attempt.execution.take();
        self.cancellation.take();
        self.state = match self.state {
            FinalTaskSubmissionState::Prepared => FinalTaskSubmissionState::NotDispatched,
            FinalTaskSubmissionState::AwaitingResponse => FinalTaskSubmissionState::DeliveryUnknown,
            state => state,
        };
    }

    fn ensure_client(&self, client: &MemoryClient) -> Result<(), FinalTaskSubmissionError> {
        if Arc::ptr_eq(&self.owner, &client.owner) {
            Ok(())
        } else {
            Err(FinalTaskSubmissionError::DifferentClient)
        }
    }

    fn phase_error(&self) -> FinalTaskSubmissionError {
        if self.state == FinalTaskSubmissionState::DeliveryUnknown {
            FinalTaskSubmissionError::TaskCreationDeliveryUnknown(Box::new(
                McpError::invalid_request(
                    "The one-shot Task submission already stopped after possible publication",
                ),
            ))
        } else {
            FinalTaskSubmissionError::InvalidState
        }
    }

    fn fail_read(&mut self, error: McpError) -> FinalTaskSubmissionError {
        self.close();
        FinalTaskSubmissionError::TaskCreationDeliveryUnknown(Box::new(error))
    }
}

struct SubmissionSendGuard<'a> {
    submission: &'a mut FinalTaskSubmission,
    cancellation: &'a McpRequestCancellation,
}

impl SubmissionSendGuard<'_> {
    fn retain(&mut self, execution: MemoryRequestExecution) {
        self.submission.request_id = Some(execution.request_id().clone());
        self.submission.cancellation = Some(self.cancellation.clone());
        self.submission.attempt.execution = Some(execution);
        self.submission.state = FinalTaskSubmissionState::AwaitingResponse;
    }

    fn interrupt(&mut self) {
        if self.submission.state != FinalTaskSubmissionState::Prepared {
            return;
        }
        if let Some(execution) = self.submission.attempt.execution.take()
            && execution.has_final_response()
        {
            self.retain(execution);
            return;
        }
        self.submission.state = if self.submission.attempt.publication.may_have_published() {
            FinalTaskSubmissionState::DeliveryUnknown
        } else {
            FinalTaskSubmissionState::NotDispatched
        };
    }
}

impl Drop for SubmissionSendGuard<'_> {
    fn drop(&mut self) {
        self.interrupt();
    }
}
