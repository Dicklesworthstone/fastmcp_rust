//! Request-owned polling and destruction for application middleware futures.

use std::future::{Future, poll_fn};
use std::task::Poll;

use fastmcp_core::runtime::{CallerContextFuture, with_caller_context};
use fastmcp_core::{McpContext, McpError, McpResult};
use fastmcp_protocol::JsonRpcRequest;

use super::{Middleware, MiddlewareDecision};
use crate::handler::BoxFuture;
use crate::{Server, catch_extension_unwind, extension_panic_error};

/// Owns the future even when an enclosing dispatch is abandoned. Taking it
/// before destruction prevents a panicking destructor from being run twice.
struct HookFuture<'a, T> {
    future: Option<BoxFuture<'a, T>>,
    boundary: &'static str,
}

impl<T> HookFuture<'_, T> {
    fn close(&mut self) -> McpResult<()> {
        catch_extension_unwind(|| drop(self.future.take()))
            .map_err(|_| extension_panic_error(self.boundary))
    }
}

impl<T> Drop for HookFuture<'_, T> {
    fn drop(&mut self) {
        // There is no response owner after abandonment, but diagnostics and
        // the caller's unwind must retain the ordinary panic boundary.
        let _ = self.close();
    }
}

async fn invoke<'a, T: Send + 'a>(
    ctx: &'a McpContext,
    boundary: &'static str,
    allow_immediate_cleanup: bool,
    make: impl FnOnce() -> BoxFuture<'a, T>,
) -> McpResult<T> {
    if !allow_immediate_cleanup {
        Server::enforce_request_context(ctx)?;
    }
    let future = catch_extension_unwind(|| with_caller_context(ctx.cx(), make))
        .map_err(|_| extension_panic_error(boundary))?;
    let mut future = HookFuture {
        future: Some(Box::pin(CallerContextFuture::new(ctx.cx(), future))),
        boundary,
    };
    let mut cancelled = std::pin::pin!(ctx.request_cancelled());
    let mut deadline = std::pin::pin!(ctx.request_deadline_elapsed());
    let mut first_poll = true;
    let result =
        poll_fn(|task| {
            with_caller_context(ctx.cx(), || {
                let immediate_cleanup = allow_immediate_cleanup && first_poll;
                first_poll = false;
                if !immediate_cleanup {
                    Server::enforce_request_context(ctx)?;
                    if cancelled.as_mut().poll(task).is_ready() {
                        return Poll::Ready(Err(McpError::request_cancelled()));
                    }
                }
                let result = catch_extension_unwind(|| {
                    future
                        .future
                        .as_mut()
                        .expect("middleware future is owned until completion")
                        .as_mut()
                        .poll(task)
                })
                .map_err(|_| extension_panic_error(boundary))?;
                if let Poll::Ready(value) = result {
                    if !immediate_cleanup {
                        Server::enforce_request_context(ctx)?;
                    }
                    return Poll::Ready(Ok(value));
                }
                Server::enforce_request_context(ctx)?;
                if cancelled.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Err(McpError::request_cancelled()));
                }
                // The shared request deadline can tighten while a hook waits.
                // This waiter uses that original clock/driver and never falls
                // back to a process-global timer or grants a fresh per-hook budget.
                match deadline.as_mut().poll(task) {
                    Poll::Ready(Ok(())) => Poll::Ready(Err(Server::request_context_error(ctx)
                        .unwrap_or_else(McpError::request_cancelled))),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            })
        })
        .await;
    // A destructor failure is an extension failure, including a future that
    // was stopped by cancellation while retaining an application-owned guard.
    future.close()?;
    result
}

pub(crate) async fn request(
    middleware: &dyn Middleware,
    ctx: &McpContext,
    request: &JsonRpcRequest,
) -> McpResult<MiddlewareDecision> {
    invoke(ctx, "middleware_on_request", false, || {
        middleware.on_request_async(ctx, request)
    })
    .await?
}

pub(crate) async fn response(
    middleware: &dyn Middleware,
    ctx: &McpContext,
    request: &JsonRpcRequest,
    value: serde_json::Value,
    enforce_liveness: bool,
) -> McpResult<serde_json::Value> {
    invoke(ctx, "middleware_on_response", !enforce_liveness, || {
        middleware.on_response_async(ctx, request, value)
    })
    .await?
}

pub(crate) async fn error(
    middleware: &dyn Middleware,
    ctx: &McpContext,
    request: &JsonRpcRequest,
    error: McpError,
) -> McpError {
    invoke(ctx, "middleware_on_error", true, || {
        middleware.on_error_async(ctx, request, error)
    })
    .await
    .unwrap_or_else(|error| error)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Wake, Waker};

    use asupersync::cx::cap::CapMask;
    use asupersync::{Budget, Cx};
    use fastmcp_core::{McpErrorCode, McpRequestCancellation};

    use super::*;

    fn context() -> McpContext {
        McpContext::new(Cx::for_request_with_budget(Budget::INFINITE), 1)
    }

    fn rpc() -> JsonRpcRequest {
        JsonRpcRequest::new("tools/call", None, 1i64)
    }

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[derive(Clone, Copy, PartialEq)]
    enum PanicAt {
        Never,
        Factory,
        Poll,
        Drop,
    }

    #[derive(Default)]
    struct Probe {
        factory: AtomicUsize,
        polls: AtomicUsize,
        drops: AtomicUsize,
        ready: AtomicBool,
        // Observe application code only. The assertions below do not mirror
        // the wrapper: they compare externally visible authority and lifetime.
        authority: Mutex<Vec<(asupersync::TaskId, [bool; 5])>>,
    }

    impl Probe {
        fn observe(&self) {
            let cx = Cx::current().expect("middleware must have an installed caller");
            let capabilities = cx.capabilities();
            self.authority.lock().unwrap().push((
                cx.task_id(),
                [
                    capabilities.spawn,
                    capabilities.time,
                    capabilities.entropy,
                    capabilities.io,
                    capabilities.remote,
                ],
            ));
        }
    }

    struct ProbeFuture {
        probe: Arc<Probe>,
        panic_at: PanicAt,
    }

    impl Future for ProbeFuture {
        type Output = McpResult<MiddlewareDecision>;

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            self.probe.observe();
            self.probe.polls.fetch_add(1, Ordering::AcqRel);
            assert!(self.panic_at != PanicAt::Poll, "private middleware poll");
            if self.probe.ready.load(Ordering::Acquire) {
                Poll::Ready(Ok(MiddlewareDecision::Continue))
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for ProbeFuture {
        fn drop(&mut self) {
            self.probe.observe();
            self.probe.drops.fetch_add(1, Ordering::AcqRel);
            assert!(self.panic_at != PanicAt::Drop, "private middleware drop");
        }
    }

    struct ProbeMiddleware {
        probe: Arc<Probe>,
        panic_at: PanicAt,
    }

    impl Middleware for ProbeMiddleware {
        fn on_request_async<'a>(
            &'a self,
            _: &'a McpContext,
            _: &'a JsonRpcRequest,
        ) -> BoxFuture<'a, McpResult<MiddlewareDecision>> {
            self.probe.observe();
            self.probe.factory.fetch_add(1, Ordering::AcqRel);
            assert!(
                self.panic_at != PanicAt::Factory,
                "private middleware factory"
            );
            Box::pin(ProbeFuture {
                probe: Arc::clone(&self.probe),
                panic_at: self.panic_at,
            })
        }
    }

    #[test]
    fn pending_middleware_keeps_admitted_authority_through_wider_poll_and_drop() {
        let ctx = context();
        let rpc = rpc();
        let host = Cx::for_request_with_budget(Budget::INFINITE);
        assert_ne!(ctx.cx().task_id(), host.task_id());
        let _host = Cx::set_current(Some(host.clone()));
        let probe = Arc::new(Probe::default());
        let middleware = ProbeMiddleware {
            probe: Arc::clone(&probe),
            panic_at: PanicAt::Never,
        };
        let mut future = Box::pin(request(&middleware, &ctx, &rpc));
        {
            let _ceiling = Cx::push_restriction(CapMask::none());
            assert!(poll_once(future.as_mut()).is_pending());
        }
        assert!(poll_once(future.as_mut()).is_pending());
        drop(future);
        assert_eq!(probe.factory.load(Ordering::Acquire), 1);
        assert_eq!(probe.polls.load(Ordering::Acquire), 2);
        assert_eq!(probe.drops.load(Ordering::Acquire), 1);
        let observed = probe.authority.lock().unwrap();
        assert_eq!(observed.len(), 4);
        assert!(
            observed
                .iter()
                .all(|(task, effects)| { *task == ctx.cx().task_id() && *effects == [false; 5] })
        );
        assert_eq!(Cx::current().unwrap().task_id(), host.task_id());
        assert!(host.checkpoint().is_ok());
    }

    #[test]
    fn cancellation_wakes_and_drops_pending_hook_without_polling_it_again() {
        struct Woken(AtomicBool);
        impl Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        let cancellation = McpRequestCancellation::new();
        let ctx = context().with_request_cancellation(cancellation.clone());
        let rpc = rpc();
        let probe = Arc::new(Probe::default());
        let middleware = ProbeMiddleware {
            probe: Arc::clone(&probe),
            panic_at: PanicAt::Never,
        };
        let mut future = std::pin::pin!(request(&middleware, &ctx, &rpc));
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut task = Context::from_waker(&waker);
        assert!(future.as_mut().poll(&mut task).is_pending());
        assert!(cancellation.cancel());
        assert!(woken.0.load(Ordering::Acquire));
        let Poll::Ready(Err(error)) = future.as_mut().poll(&mut task) else {
            panic!("cancellation must complete the pending middleware");
        };
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert_eq!(probe.polls.load(Ordering::Acquire), 1);
        assert_eq!(probe.drops.load(Ordering::Acquire), 1);
        assert!(ctx.cx().checkpoint().is_ok());
    }

    #[test]
    fn shared_deadline_tightening_stops_an_already_pending_hook() {
        let ctx = context();
        let rpc = rpc();
        let probe = Arc::new(Probe::default());
        let middleware = ProbeMiddleware {
            probe: Arc::clone(&probe),
            panic_at: PanicAt::Never,
        };
        let mut future = std::pin::pin!(request(&middleware, &ctx, &rpc));
        assert!(poll_once(future.as_mut()).is_pending());
        let _tightened = ctx
            .clone()
            .with_budget_ceiling(Budget::new().with_deadline(ctx.cx().now()));
        let Poll::Ready(Err(error)) = poll_once(future.as_mut()) else {
            panic!("the original shared deadline must end the hook");
        };
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert_eq!(error.message, "Request timeout exceeded");
        assert_eq!(probe.polls.load(Ordering::Acquire), 1);
        assert_eq!(probe.drops.load(Ordering::Acquire), 1);
    }

    #[test]
    fn factory_poll_and_completion_drop_panics_are_redacted_and_contained() {
        for panic_at in [PanicAt::Factory, PanicAt::Poll, PanicAt::Drop] {
            let ctx = context();
            let rpc = rpc();
            let probe = Arc::new(Probe::default());
            probe.ready.store(true, Ordering::Release);
            let middleware = ProbeMiddleware {
                probe: Arc::clone(&probe),
                panic_at,
            };
            let mut future = Box::pin(request(&middleware, &ctx, &rpc));
            let Poll::Ready(Err(error)) = poll_once(future.as_mut()) else {
                panic!("a callback panic must become one terminal error");
            };
            assert_eq!(error.code, McpErrorCode::InternalError);
            assert_eq!(error.message, "Internal server error");
            drop(future);
            assert_eq!(probe.factory.load(Ordering::Acquire), 1);
            assert_eq!(
                probe.drops.load(Ordering::Acquire),
                usize::from(panic_at != PanicAt::Factory)
            );
        }
    }

    #[test]
    fn abandoned_pending_hook_contains_destructor_panic() {
        let ctx = context();
        let rpc = rpc();
        let probe = Arc::new(Probe::default());
        let middleware = ProbeMiddleware {
            probe: Arc::clone(&probe),
            panic_at: PanicAt::Drop,
        };
        let mut future = Box::pin(request(&middleware, &ctx, &rpc));
        assert!(poll_once(future.as_mut()).is_pending());
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(future))).is_ok());
        assert_eq!(probe.drops.load(Ordering::Acquire), 1);
    }

    struct Cleanup {
        name: &'static str,
        events: Arc<Mutex<Vec<&'static str>>>,
        pending: bool,
    }

    impl Middleware for Cleanup {
        fn on_error_async<'a>(
            &'a self,
            _: &'a McpContext,
            _: &'a JsonRpcRequest,
            error: McpError,
        ) -> BoxFuture<'a, McpError> {
            Box::pin(async move {
                self.events.lock().unwrap().push(self.name);
                if self.pending {
                    std::future::pending::<()>().await;
                }
                error
            })
        }
    }

    #[test]
    fn stopped_error_hooks_get_one_cleanup_poll_and_continue_in_reverse_order() {
        let ctx = context();
        let rpc = rpc();
        ctx.request_cancellation().cancel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let first = Cleanup {
            name: "first",
            events: Arc::clone(&events),
            pending: false,
        };
        let second = Cleanup {
            name: "second",
            events: Arc::clone(&events),
            pending: true,
        };
        let server = crate::ServerBuilder::new("middleware-cleanup", "1").build();
        let stack: [&dyn Middleware; 2] = [&first, &second];
        let cancellation = ctx.request_cancellation();
        let mut cleanup = std::pin::pin!(server.finalize_middleware_result(
            &cancellation,
            &stack,
            &ctx,
            &rpc,
            Err(McpError::request_cancelled()),
        ));
        let Poll::Ready(Err(error)) = poll_once(cleanup.as_mut()) else {
            panic!("stopped cleanup must not await detached work");
        };
        assert_eq!(error.code, McpErrorCode::RequestCancelled);
        assert_eq!(*events.lock().unwrap(), ["second", "first"]);
    }
}
