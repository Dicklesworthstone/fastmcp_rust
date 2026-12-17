//! One explicit remote cancellation for a caller-owned native Task driver.
//!
//! The signal carries no Task identifier or authority. Its driver retains the
//! exact client, invocation budget and latest admitted snapshot. An in-flight
//! attempt is latched before the transport is polled; dropping the future cannot
//! turn uncertain delivery into permission to retry.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

#[cfg(unix)]
use super::Client;
#[cfg(feature = "websocket-experimental")]
use super::{AsyncRead, AsyncWrite, WebSocketClient};
use super::{
    Cx, FinalTaskDriver, FinalTaskId, FinalTaskWaitOutcome, Future, HttpTaskInputTransport,
    McpError, McpRequestCancellation, McpResult, MemoryClient, Poll, TaskDriveWatchTransport,
    TaskInputTransport, WaitBudget, checkpoint_task_operation, drive_task_inner,
    drive_task_watching_inner, ready_outcome, with_caller,
};

const READY: u8 = 0;
const UNCONFIRMED: u8 = 1;
const ACKNOWLEDGED: u8 = 2;

/// Evidence about a native driver's single cancellation attempt.
///
/// This is local delivery state, never the remote Task's lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalTaskCancellationState {
    /// No cancellation transport has been polled under an admitted wait budget.
    Ready,
    /// An attempt started without a retained valid acknowledgement. It may have
    /// reached the peer; errors and future abandonment never reset this state.
    Unconfirmed,
    /// The exact `tasks/cancel` acknowledgement was admitted. The remote Task
    /// may still be working; no terminal snapshot is fabricated.
    Acknowledged,
}

struct CancellationControl {
    requested: McpRequestCancellation,
    attempt: AtomicU8,
}

/// An independent request to cancel one driver's remote Task.
///
/// Obtain this from [`FinalTaskDriver::cancellation_handle`] before driving.
/// Calling [`Self::request`] wakes an active poll or subscription and retires
/// that invocation's current observation before one `tasks/cancel` attempt.
/// No task, thread, connection, credential, or replacement caller is created.
/// A request made while idle is considered by the next drive invocation.
///
/// The existing `McpRequestCancellation` parameter only stops local observation;
/// cancelling it or the caller's `Cx` never authorizes remote cancellation.
/// All clones share one attempt. Acknowledgement and uncertainty stop further
/// automatic driving; use the retained Task handle for explicit reconciliation.
#[derive(Clone)]
pub struct FinalTaskCancellationHandle {
    control: Arc<CancellationControl>,
}

impl FinalTaskCancellationHandle {
    pub(super) fn new() -> Self {
        Self {
            control: Arc::new(CancellationControl {
                requested: McpRequestCancellation::new(),
                attempt: AtomicU8::new(READY),
            }),
        }
    }

    /// Requests one remote cancellation. Repeated calls only retain the signal;
    /// they cannot send another request or reset an uncertain attempt.
    pub fn request(&self) {
        self.control.requested.cancel();
    }

    /// Whether this handle has explicitly requested remote cancellation.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.control.requested.is_cancel_requested()
    }

    /// Returns evidence about delivery, without exposing identifiers or data.
    #[must_use]
    pub fn state(&self) -> FinalTaskCancellationState {
        match self.control.attempt.load(Ordering::Acquire) {
            READY => FinalTaskCancellationState::Ready,
            UNCONFIRMED => FinalTaskCancellationState::Unconfirmed,
            ACKNOWLEDGED => FinalTaskCancellationState::Acknowledged,
            _ => unreachable!("private Task cancellation state"),
        }
    }

    fn claim(&self) -> McpResult<()> {
        self.control
            .attempt
            .compare_exchange(READY, UNCONFIRMED, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| {
                McpError::invalid_request(
                    "Final Task cancellation was already attempted; it will not be repeated",
                )
            })
    }

    fn acknowledge(&self) {
        self.control.attempt.store(ACKNOWLEDGED, Ordering::Release);
    }
}

/// Only existing native connection owners can perform this operation. The
/// driver never reconstructs endpoint, authentication or request-ID authority.
pub(super) trait TaskCancellationTransport: TaskInputTransport {
    async fn cancel(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
    ) -> Result<(), Self::Error>;
}

impl TaskCancellationTransport for HttpTaskInputTransport<'_> {
    async fn cancel(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
    ) -> Result<(), Self::Error> {
        checkpoint_task_operation(cx, cancellation)?;
        self.client_mut()
            .cancel_final_task(cx, task_id)
            .await
            .map(|_| ())
    }
}

impl TaskCancellationTransport for MemoryClient {
    async fn cancel(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
    ) -> McpResult<()> {
        self.cancel_task_final(cx, cancellation, task_id)
            .await
            .map(|_| ())
    }
}

#[cfg(unix)]
impl TaskCancellationTransport for Client {
    async fn cancel(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
    ) -> McpResult<()> {
        self.cancel_task_final_with_cx(cx, cancellation, task_id)
            .await
            .map(|_| ())
    }
}

#[cfg(feature = "websocket-experimental")]
impl<IO> TaskCancellationTransport for WebSocketClient<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn cancel(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
    ) -> McpResult<()> {
        checkpoint_task_operation(cx, cancellation)?;
        self.cancel_task_final(cx, task_id).await.map(|_| ())
    }
}

fn retained_outcome(driver: &FinalTaskDriver) -> Option<FinalTaskWaitOutcome> {
    if let Some(outcome) = ready_outcome(driver.task())
        && outcome != FinalTaskWaitOutcome::InputRequired
    {
        return Some(outcome);
    }
    match driver.remote_cancellation.state() {
        FinalTaskCancellationState::Ready => None,
        FinalTaskCancellationState::Unconfirmed => {
            Some(FinalTaskWaitOutcome::CancellationUnconfirmed)
        }
        FinalTaskCancellationState::Acknowledged => {
            Some(FinalTaskWaitOutcome::CancellationRequested)
        }
    }
}

async fn until_requested<F: Future>(
    control: &FinalTaskCancellationHandle,
    operation: F,
) -> Option<F::Output> {
    let mut operation = std::pin::pin!(operation);
    let mut requested = std::pin::pin!(control.control.requested.cancelled());
    std::future::poll_fn(|task_cx| {
        if requested.as_mut().poll(task_cx).is_ready() {
            return Poll::Ready(None);
        }
        let result = operation.as_mut().poll(task_cx);
        // A callback or ready transport can request cancellation in its own poll.
        // Retire that operation before issuing any remote cancellation request.
        if control.is_requested() {
            Poll::Ready(None)
        } else {
            result.map(Some)
        }
    })
    .await
}

async fn cancel_driver<T: TaskCancellationTransport>(
    driver: &mut FinalTaskDriver,
    cx: &Cx,
    client: &mut T,
    cancellation: &McpRequestCancellation,
    budget: &WaitBudget,
) -> Result<FinalTaskWaitOutcome, T::Error> {
    // A terminal snapshot admitted by the last poll is still an authoritative
    // outcome. Never send cancellation for work already known to be terminal.
    if let Some(outcome) = retained_outcome(driver) {
        return Ok(outcome);
    }
    let control = driver.remote_cancellation.clone();
    let task_id = driver.task_id().clone();
    let attempt = async {
        // The budget guard checks local cancellation, retention, caller deadline
        // and timer authority before this first poll can claim the attempt.
        checkpoint_task_operation(cx, cancellation)?;
        control.claim()?;
        client.cancel(cx, cancellation, task_id).await?;
        // Retain an admitted ACK before the guard's final lifetime fence. A
        // concurrent local cancellation cannot erase known remote delivery.
        control.acknowledge();
        Ok::<(), T::Error>(())
    };
    let result = budget.guard(cx, cancellation, attempt).await;
    if control.state() == FinalTaskCancellationState::Acknowledged {
        return Ok(FinalTaskWaitOutcome::CancellationRequested);
    }
    match result {
        Ok(result) => result.map(|()| FinalTaskWaitOutcome::CancellationRequested),
        Err(outcome) => Ok(outcome),
    }
}

pub(super) async fn drive_task<T: TaskCancellationTransport>(
    driver: &mut FinalTaskDriver,
    cx: &Cx,
    client: &mut T,
    cancellation: &McpRequestCancellation,
) -> Result<FinalTaskWaitOutcome, T::Error> {
    if let Some(outcome) = retained_outcome(driver) {
        return Ok(outcome);
    }
    let caller = with_caller(cx, || {
        Cx::current().expect("Task drive caller is installed")
    });
    let cx = &caller;
    let mut budget = WaitBudget::new(cx, driver.policy.wait.timeout, driver.task())?;
    let control = driver.remote_cancellation.clone();
    let result = until_requested(
        &control,
        Box::pin(drive_task_inner(
            driver,
            cx,
            client,
            cancellation,
            &mut budget,
        )),
    )
    .await;
    // until_requested has dropped the entire inner future and its request
    // custody before client and driver are borrowed for remote cancellation.
    match result {
        Some(result) => result,
        None => Box::pin(cancel_driver(driver, cx, client, cancellation, &budget)).await,
    }
}

pub(super) async fn drive_task_watching<T>(
    driver: &mut FinalTaskDriver,
    cx: &Cx,
    client: &mut T,
    cancellation: &McpRequestCancellation,
    options: T::Options,
) -> Result<FinalTaskWaitOutcome, T::Error>
where
    T: TaskDriveWatchTransport + TaskCancellationTransport,
{
    if let Some(outcome) = retained_outcome(driver) {
        return Ok(outcome);
    }
    let caller = with_caller(cx, || {
        Cx::current().expect("Task drive caller is installed")
    });
    let cx = &caller;
    let mut budget = WaitBudget::new(cx, driver.policy.wait.timeout, driver.task())?;
    let control = driver.remote_cancellation.clone();
    let result = until_requested(
        &control,
        Box::pin(drive_task_watching_inner(
            driver,
            cx,
            client,
            cancellation,
            options,
            &mut budget,
        )),
    )
    .await;
    // In particular, TaskDriveWatch::drop retires only this driver's listener;
    // a cancel RPC cannot run alongside its abandoned subscription ingress.
    match result {
        Some(result) => result,
        None => Box::pin(cancel_driver(driver, cx, client, cancellation, &budget)).await,
    }
}

#[cfg(test)]
mod tests;
