use super::*;
use crate::task_wait::{
    FinalTask, FinalTaskDrivePolicy, FinalTaskHandle, FinalTaskInputResponses, FinalTaskWaitPolicy,
    FinalUpdateTaskResult,
};
use asupersync::cx::cap::{CapMask, CapSet, CapSetRuntimeMask};
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::{TimerDriverHandle, VirtualClock};
use serde_json::json;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Wake, Waker};
use std::time::Duration;

const NO_IO: CapMask = CapSet::<true, true, true, false, true>::MASK;
const NO_TIME: CapMask = CapSet::<true, false, true, true, true>::MASK;

fn runtime() -> (
    asupersync::runtime::Runtime,
    Cx,
    Arc<VirtualClock>,
    TimerDriverHandle,
) {
    let clock = Arc::new(VirtualClock::new());
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .with_timer_driver(timer.clone())
        .build()
        .unwrap();
    let caller = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    (runtime, caller, clock, timer)
}

fn poll_as<F: Future + ?Sized>(future: Pin<&mut F>, ambient: &Cx) -> Poll<F::Output> {
    let _ambient = Cx::set_current(Some(ambient.clone()));
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn restricted(cx: &Cx, mask: CapMask) -> Cx {
    let _caller = Cx::set_current(Some(cx.clone()));
    let _restriction = Cx::push_restriction(mask);
    Cx::current().unwrap()
}

fn driver() -> FinalTaskDriver {
    let task: FinalTask = serde_json::from_value(json!({
        "taskId":"bounded-cancellation","status":"working",
        "createdAt":"2026-07-28T00:00:00Z",
        "lastUpdatedAt":"2026-07-28T00:00:01Z",
        "ttlMs":null,"pollIntervalMs":1000
    }))
    .unwrap();
    FinalTaskHandle::new(task).into_driver(
        FinalTaskDrivePolicy::new(
            FinalTaskWaitPolicy::new(Duration::from_millis(100), 4, Duration::from_secs(1))
                .unwrap(),
            1,
            4,
            4096,
            4096,
        )
        .unwrap(),
    )
}

enum CancelReply {
    Pending,
    Acknowledged,
    AcknowledgedAndLocallyCancelled,
}

struct Transport {
    reply: CancelReply,
    allowed_io: bool,
    calls: usize,
    effects: usize,
}

impl TaskInputTransport for Transport {
    type Error = McpError;

    async fn read(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _task_id: FinalTaskId,
    ) -> McpResult<FinalTask> {
        panic!("the peer poll minimum is beyond the original invocation deadline");
    }

    fn input_context(&self) -> McpResult<(crate::ReverseRequestHandlers, serde_json::Value)> {
        panic!("a working Task has no input callbacks");
    }

    async fn update(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
        _task: &FinalTask,
        _responses: FinalTaskInputResponses,
    ) -> McpResult<FinalUpdateTaskResult> {
        panic!("remote cancellation cannot create an input update");
    }
}

impl TaskCancellationTransport for Transport {
    async fn cancel(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
    ) -> McpResult<()> {
        self.calls += 1;
        assert_eq!(
            self.calls, 1,
            "a cancellation mutation must not be repeated"
        );
        assert_eq!(task_id.as_str(), "bounded-cancellation");
        assert_eq!(cx.capabilities().io, self.allowed_io);
        assert_eq!(Cx::current().unwrap().capabilities().io, self.allowed_io);
        if !self.allowed_io {
            return Err(McpError::invalid_request("test transport denied IO"));
        }
        self.effects += 1;
        match self.reply {
            CancelReply::Pending => std::future::pending().await,
            CancelReply::Acknowledged => Ok(()),
            CancelReply::AcknowledgedAndLocallyCancelled => {
                cancellation.cancel();
                Ok(())
            }
        }
    }
}

#[test]
fn cancellation_request_wakes_a_parked_operation_without_polling_it_again() {
    #[derive(Default)]
    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let control = FinalTaskCancellationHandle::new();
    let polls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&polls);
    let operation = std::future::poll_fn(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Poll::<()>::Pending
    });
    let mut waiting = std::pin::pin!(until_requested(&control, operation));
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    control.clone().request();
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Ready(None)));
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(control.state(), FinalTaskCancellationState::Ready);
}

#[test]
fn remote_cancellation_keeps_the_original_deadline_after_observation() {
    let (runtime, owner, clock, timer) = runtime();
    let mut driver = driver();
    let control = driver.cancellation_handle();
    let local = McpRequestCancellation::new();
    let mut transport = Transport {
        reply: CancelReply::Pending,
        allowed_io: true,
        calls: 0,
        effects: 0,
    };
    let mut driving = Box::pin(drive_task(&mut driver, &owner, &mut transport, &local));
    assert!(poll_as(driving.as_mut(), &owner).is_pending());
    clock.advance(75_000_000);
    let _ = timer.process_timers();
    control.request();
    assert!(poll_as(driving.as_mut(), &owner).is_pending());
    assert_eq!(control.state(), FinalTaskCancellationState::Unconfirmed);
    clock.advance(25_000_000);
    let _ = timer.process_timers();
    assert!(matches!(
        poll_as(driving.as_mut(), &owner),
        Poll::Ready(Ok(FinalTaskWaitOutcome::DeadlineElapsed))
    ));
    drop(driving);
    assert_eq!(transport.calls, 1);
    assert_eq!(transport.effects, 1);
    assert_eq!(timer.pending_count(), 0);
    let mut resumed = Box::pin(drive_task(&mut driver, &owner, &mut transport, &local));
    assert!(matches!(
        poll_as(resumed.as_mut(), &owner),
        Poll::Ready(Ok(FinalTaskWaitOutcome::CancellationUnconfirmed))
    ));
    drop(resumed);
    assert_eq!(transport.calls, 1);
    drop(owner);
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn remote_cancellation_retains_the_initial_effect_ceiling_and_refuses_missing_time() {
    for io_allowed in [false, true] {
        let (runtime, owner, _, timer) = runtime();
        let ambient = restricted(&owner, if io_allowed { CapMask::all() } else { NO_IO });
        let mut driver = driver();
        let control = driver.cancellation_handle();
        let local = McpRequestCancellation::new();
        let mut transport = Transport {
            reply: CancelReply::Acknowledged,
            allowed_io: io_allowed,
            calls: 0,
            effects: 0,
        };
        let mut driving = Box::pin(drive_task(&mut driver, &owner, &mut transport, &local));
        assert!(poll_as(driving.as_mut(), &ambient).is_pending());
        control.request();
        // A wider context on the later poll cannot restore IO authority.
        let result = poll_as(driving.as_mut(), &owner);
        if io_allowed {
            assert!(matches!(
                result,
                Poll::Ready(Ok(FinalTaskWaitOutcome::CancellationRequested))
            ));
        } else {
            assert!(matches!(result, Poll::Ready(Err(_))));
        }
        drop(driving);
        assert_eq!(transport.effects, usize::from(io_allowed));
        assert_eq!(timer.pending_count(), 0);
        drop(ambient);
        drop(owner);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    let (runtime, owner, _, timer) = runtime();
    let denied = restricted(&owner, NO_TIME);
    let mut driver = driver();
    let control = driver.cancellation_handle();
    control.request();
    let local = McpRequestCancellation::new();
    let mut transport = Transport {
        reply: CancelReply::Acknowledged,
        allowed_io: true,
        calls: 0,
        effects: 0,
    };
    let mut driving = Box::pin(drive_task(&mut driver, &owner, &mut transport, &local));
    assert!(matches!(
        poll_as(driving.as_mut(), &denied),
        Poll::Ready(Ok(FinalTaskWaitOutcome::TimerUnavailable))
    ));
    drop(driving);
    assert_eq!(transport.calls, 0);
    assert_eq!(control.state(), FinalTaskCancellationState::Ready);
    assert_eq!(timer.pending_count(), 0);
    drop(denied);
    drop(owner);
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn admitted_cancel_ack_survives_same_poll_local_cancellation() {
    let (runtime, owner, _, timer) = runtime();
    let mut driver = driver();
    let control = driver.cancellation_handle();
    control.request();
    let local = McpRequestCancellation::new();
    let mut transport = Transport {
        reply: CancelReply::AcknowledgedAndLocallyCancelled,
        allowed_io: true,
        calls: 0,
        effects: 0,
    };
    let mut driving = Box::pin(drive_task(&mut driver, &owner, &mut transport, &local));
    assert!(matches!(
        poll_as(driving.as_mut(), &owner),
        Poll::Ready(Ok(FinalTaskWaitOutcome::CancellationRequested))
    ));
    drop(driving);
    assert!(local.is_cancel_requested());
    assert_eq!(control.state(), FinalTaskCancellationState::Acknowledged);
    assert!(matches!(driver.task(), FinalTask::Working(_)));
    assert_eq!(transport.effects, 1);
    assert_eq!(timer.pending_count(), 0);
    drop(owner);
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}
