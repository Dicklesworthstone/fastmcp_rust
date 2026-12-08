//! Explicit, caller-owned recovery of modern HTTP catalog observations.
//!
//! A new listen starts a new observation interval. No missed notifications,
//! ordinary requests, mutation, or Last-Event-ID are replayed.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::types::Time;
use fastmcp_core::McpRequestCancellation;
use fastmcp_core::runtime::CallerContextFuture;

use crate::http_auth::caller::with_caller;
use crate::http_executor::{
    ClientHttpConnection, ModernHttpClient, ModernHttpSubscriptionListenError,
    ModernHttpSubscriptionListenEvent, ModernHttpSubscriptionListener,
};
use crate::sse::SseLimits;
use crate::{
    HttpClient, HttpClientError, RequestId, SubscriptionFilter, SubscriptionListenRequest,
};

const MAX_RECONNECTIONS: usize = 8;
const CHECKPOINT_INTERVAL: Duration = Duration::from_millis(20);

/// Finite, opt-in recovery limits for one catalog observation owner.
///
/// The timeout starts at construction and includes caller pauses, admission,
/// and backoff. The original client's subscription absolute timeout and both
/// the original and subsequent caller deadlines can only shorten it. Backoff
/// doubles across interruptions; an acknowledged replacement never resets it
/// or refunds an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpSubscriptionRecoveryPolicy {
    maximum_reconnections: usize,
    timeout: Duration,
    minimum_delay: Duration,
    maximum_delay: Duration,
}

impl Default for HttpSubscriptionRecoveryPolicy {
    fn default() -> Self {
        Self {
            maximum_reconnections: 4,
            timeout: Duration::from_secs(300),
            minimum_delay: Duration::from_secs(1),
            maximum_delay: Duration::from_secs(30),
        }
    }
}

impl HttpSubscriptionRecoveryPolicy {
    /// Accepts 1..=8 reconnections, 1 ms..=24 hours of total observation,
    /// and nondecreasing backoff bounds between 1 ms and 60 seconds.
    pub fn new(
        maximum_reconnections: usize,
        timeout: Duration,
        minimum_delay: Duration,
        maximum_delay: Duration,
    ) -> Result<Self, HttpSubscriptionRecoveryError> {
        if !(1..=MAX_RECONNECTIONS).contains(&maximum_reconnections)
            || timeout < Duration::from_millis(1)
            || timeout > Duration::from_hours(24)
            || minimum_delay < Duration::from_millis(1)
            || minimum_delay > maximum_delay
            || maximum_delay > Duration::from_secs(60)
        {
            return Err(HttpSubscriptionRecoveryError::InvalidPolicy);
        }
        Ok(Self {
            maximum_reconnections,
            timeout,
            minimum_delay,
            maximum_delay,
        })
    }

    #[must_use]
    pub const fn maximum_reconnections(self) -> usize {
        self.maximum_reconnections
    }

    #[must_use]
    pub const fn timeout(self) -> Duration {
        self.timeout
    }

    #[must_use]
    pub const fn minimum_delay(self) -> Duration {
        self.minimum_delay
    }

    #[must_use]
    pub const fn maximum_delay(self) -> Duration {
        self.maximum_delay
    }

    fn delay(self, attempt: usize) -> Duration {
        self.minimum_delay
            .saturating_mul(1_u32 << attempt.saturating_sub(1).min(MAX_RECONNECTIONS))
            .min(self.maximum_delay)
    }
}

/// Visible observation boundaries and strictly admitted stream records.
// Public enum whose `Stream` variant is destructured directly by consumers;
// boxing `ModernHttpSubscriptionListenEvent` would break public pattern matches.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum HttpSubscriptionWatchEvent {
    /// An ordinary admitted event, including the initial acknowledgement.
    Stream {
        request_id: RequestId,
        event: ModernHttpSubscriptionListenEvent,
    },
    /// Observation stopped. Cached final results have already been invalidated.
    /// The numbered replacement is reserved, but has not yet been sent.
    ObservationGap {
        previous_request_id: RequestId,
        reconnection_attempt: usize,
    },
    /// A fresh listen acknowledged the shown subset of the original request.
    /// Notifications during the gap may have been lost; this is not replay or
    /// a claim of continuous observation. This replaces that stream's ACK event.
    Recovered {
        previous_request_id: RequestId,
        request_id: RequestId,
        reconnection_attempt: usize,
        accepted_filter: SubscriptionFilter,
    },
}

/// A terminal local refusal or the original non-retryable transport cause.
#[derive(Debug)]
pub enum HttpSubscriptionRecoveryError {
    InvalidPolicy,
    ModernHttpRequired,
    WrongClient,
    /// A polled event future was abandoned. This owner cannot reopen a stream.
    Closed,
    ReconnectionLimit,
    CallerCancelled,
    DeadlineExpired,
    TimerUnavailable,
    Http(HttpClientError),
    Stream(ModernHttpSubscriptionListenError),
}

impl fmt::Display for HttpSubscriptionRecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => f.write_str("invalid HTTP subscription recovery policy"),
            Self::ModernHttpRequired => f.write_str("subscription recovery requires modern HTTP"),
            Self::WrongClient => {
                f.write_str("subscription recovery belongs to another HTTP client")
            }
            Self::Closed => f.write_str("HTTP subscription observer was abandoned and is closed"),
            Self::ReconnectionLimit => {
                f.write_str("HTTP subscription reconnection budget exhausted")
            }
            Self::CallerCancelled => f.write_str("HTTP subscription observation was cancelled"),
            Self::DeadlineExpired => f.write_str("HTTP subscription observation deadline elapsed"),
            Self::TimerUnavailable => f.write_str(
                "HTTP subscription recovery requires caller time capability and timer driver",
            ),
            Self::Http(error) => error.fmt(f),
            Self::Stream(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for HttpSubscriptionRecoveryError {}

impl From<HttpClientError> for HttpSubscriptionRecoveryError {
    fn from(error: HttpClientError) -> Self {
        Self::Http(error)
    }
}

impl HttpClient {
    /// Creates an opt-in observer with a bounded fresh-listen recovery policy.
    ///
    /// Construction validates policy and binds this exact client, modern
    /// discovery, request metadata, filter, resource relations, and caller.
    /// The first [`HttpSubscriptionWatch::next_event`] sends the initial listen.
    /// Ordinary requests and other observers can use this client between polls.
    /// Only a record-boundary EOF, confirmed interrupted body read, or idle
    /// timeout after that stream's own ACK permits a replacement. Malformed records,
    /// authorization/open failures, absolute expiry, and server terminal signals
    /// never authorize another listen. Every replacement uses a fresh request ID.
    pub fn watch_subscriptions_recovering(
        &mut self,
        cx: &Cx,
        notifications: impl Into<SubscriptionListenRequest>,
        limits: SseLimits,
        policy: HttpSubscriptionRecoveryPolicy,
    ) -> Result<HttpSubscriptionWatch, HttpSubscriptionRecoveryError> {
        let notifications = notifications.into();
        notifications
            .validate()
            .map_err(HttpClientError::CoreResult)?;
        self.refuse_http_catalog_task_ids(notifications.notifications())?;
        let modern = match &self.connection {
            ClientHttpConnection::Modern(modern) => modern.clone(),
            #[cfg(feature = "legacy-2024-11-05")]
            ClientHttpConnection::LegacySse(_) => {
                return Err(HttpSubscriptionRecoveryError::ModernHttpRequired);
            }
        };
        let caller = with_caller(cx, || {
            Cx::current().expect("subscription caller is installed")
        });
        let budget = WatchBudget::new(
            &caller,
            policy
                .timeout
                .min(modern.subscription_timeout_policy().absolute_timeout()),
        )?;
        let cancellation = McpRequestCancellation::new();
        budget.check(&caller, &caller, &cancellation)?;
        Ok(HttpSubscriptionWatch {
            notifications,
            limits,
            cancellation: cancellation.clone(),
            reconnection_attempts: 0,
            finished: false,
            state: Some(WatchState {
                owner: Arc::clone(&self.http_subscription_owner),
                modern,
                caller,
                budget,
                cancellation,
                policy,
                listener: None,
                reconnections: 0,
                recovery: None,
                finished: false,
            }),
        })
    }
}

/// Reusable caller-owned observation custody, with no background worker.
///
/// Dropping this owner closes only its HTTP response. Dropping a **polled**
/// `next_event` future permanently closes the owner, also during admission or
/// backoff: a later poll cannot silently restart or refund that abandoned work.
/// An unpolled future has no effect. Each poll requires the originating client;
/// replacing its connection invalidates the binding. No remote cancellation or
/// ordinary application request is replayed by recovery.
#[must_use = "poll events, close explicitly, or drop the observation owner"]
pub struct HttpSubscriptionWatch {
    notifications: SubscriptionListenRequest,
    limits: SseLimits,
    cancellation: McpRequestCancellation,
    reconnection_attempts: usize,
    finished: bool,
    state: Option<WatchState>,
}

impl fmt::Debug for HttpSubscriptionWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSubscriptionWatch")
            .field("reconnection_attempts", &self.reconnection_attempts)
            .field("closed", &(self.finished || self.state.is_none()))
            .finish_non_exhaustive()
    }
}

impl HttpSubscriptionWatch {
    /// The immutable original filter, for comparing partial acknowledgements.
    #[must_use]
    pub fn requested_filter(&self) -> &SubscriptionFilter {
        self.notifications.notifications()
    }

    /// Replacements reserved so far, including a pending backoff. Success
    /// never refunds the counter, and abandoning a wait cannot reuse it.
    #[must_use]
    pub const fn reconnection_attempts(&self) -> usize {
        self.reconnection_attempts
    }

    /// Cancels only this observation owner, including pending admission/backoff.
    #[must_use]
    pub fn cancellation_handle(&self) -> McpRequestCancellation {
        self.cancellation.clone()
    }

    /// Releases observation custody without sending a wire request.
    pub fn close(&mut self) {
        if let Some(state) = self.state.take() {
            let caller = state.caller.clone();
            with_caller(&caller, || drop(state));
        }
        self.finished = true;
    }

    pub async fn next_event(
        &mut self,
        cx: &Cx,
        client: &mut HttpClient,
    ) -> Result<Option<HttpSubscriptionWatchEvent>, HttpSubscriptionRecoveryError> {
        if self.finished {
            return Ok(None);
        }
        let state = self
            .state
            .as_ref()
            .ok_or(HttpSubscriptionRecoveryError::Closed)?;
        let caller = with_caller(cx, || {
            with_caller(&state.caller, || {
                Cx::current().expect("subscription caller is installed")
            })
        });
        // Own polling, registered wakes, and all abandonment cleanup under the
        // same non-widening authority. The inner future owns PollOwner too.
        CallerContextFuture::new(&caller, self.next_event_owned(cx, client)).await
    }

    async fn next_event_owned(
        &mut self,
        cx: &Cx,
        client: &mut HttpClient,
    ) -> Result<Option<HttpSubscriptionWatchEvent>, HttpSubscriptionRecoveryError> {
        if self.finished {
            return Ok(None);
        }
        let state = self
            .state
            .as_ref()
            .ok_or(HttpSubscriptionRecoveryError::Closed)?;
        let same_connection = match &client.connection {
            ClientHttpConnection::Modern(modern) => state.modern.same_discovery_owner(modern),
            #[cfg(feature = "legacy-2024-11-05")]
            ClientHttpConnection::LegacySse(_) => false,
        };
        if !Arc::ptr_eq(&state.owner, &client.http_subscription_owner) || !same_connection {
            return Err(HttpSubscriptionRecoveryError::WrongClient);
        }
        let state = self.state.as_mut().expect("checked observation owner");
        state.budget.tighten(&state.caller, cx);
        // All live IO custody leaves self before the first await. If this
        // future disappears, the guard releases it and invalidates stale data.
        let mut owner = PollOwner {
            client,
            state: self.state.take(),
        };
        let result = owner.drive(cx, &self.notifications, self.limits).await;
        // CallerContextFuture latched every resumed poll's ceiling. Retain it
        // with the response so a later event or explicit close cannot widen it.
        owner.state.as_mut().expect("poll owns state").caller =
            Cx::current().expect("subscription caller is installed");
        self.reconnection_attempts = owner.state.as_ref().expect("poll owns state").reconnections;
        match result {
            Ok(event) => {
                self.finished = owner.state.as_ref().expect("poll owns state").finished;
                self.state = owner.state.take().filter(|_| !self.finished);
                Ok(event)
            }
            Err(error) => {
                self.finished = true;
                Err(error)
            }
        }
    }
}

impl Drop for HttpSubscriptionWatch {
    fn drop(&mut self) {
        self.close();
    }
}

struct PollOwner<'a> {
    client: &'a mut HttpClient,
    state: Option<WatchState>,
}

impl Drop for PollOwner<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            let caller = state.caller.clone();
            with_caller(&caller, || {
                // An abandoned/refused observation may have missed invalidations.
                self.client.clear_final_result_cache();
                drop(state);
            });
        }
    }
}

impl PollOwner<'_> {
    async fn drive(
        &mut self,
        cx: &Cx,
        notifications: &SubscriptionListenRequest,
        limits: SseLimits,
    ) -> Result<Option<HttpSubscriptionWatchEvent>, HttpSubscriptionRecoveryError> {
        let state = self.state.as_mut().expect("poll owns state");
        // Retain the original runtime/authority, while every later caller and
        // the poll-local ambient frame can further restrict permitted effects.
        let caller = with_caller(cx, || {
            with_caller(&state.caller, || {
                Cx::current().expect("subscription caller is installed")
            })
        });
        let budget = state.budget;
        let cancellation = state.cancellation.clone();
        budget
            .guard(
                &caller,
                cx,
                &cancellation,
                state.next(&caller, cx, self.client, notifications, limits),
            )
            .await?
    }
}

struct WatchState {
    owner: Arc<()>,
    modern: ModernHttpClient,
    caller: Cx,
    budget: WatchBudget,
    cancellation: McpRequestCancellation,
    policy: HttpSubscriptionRecoveryPolicy,
    listener: Option<ModernHttpSubscriptionListener>,
    reconnections: usize,
    recovery: Option<PendingRecovery>,
    finished: bool,
}

struct PendingRecovery {
    previous_request_id: RequestId,
    runtime_not_before: Time,
    wall_not_before: Instant,
}

impl WatchState {
    async fn next(
        &mut self,
        cx: &Cx,
        caller: &Cx,
        client: &mut HttpClient,
        notifications: &SubscriptionListenRequest,
        limits: SseLimits,
    ) -> Result<Option<HttpSubscriptionWatchEvent>, HttpSubscriptionRecoveryError> {
        if self.listener.is_none() {
            if let Some(recovery) = &self.recovery {
                let remaining = recovery
                    .wall_not_before
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_nanos(
                        recovery.runtime_not_before.duration_since(cx.now()),
                    ));
                if !remaining.is_zero() {
                    asupersync::time::sleep(cx.now(), remaining).await;
                }
            }
            self.budget.check(cx, caller, &self.cancellation)?;
            let request_id = client.next_request_id()?;
            self.listener = Some(
                self.modern
                    .open_subscriptions_listener(cx, request_id, notifications.clone(), limits)
                    .await
                    .map_err(HttpSubscriptionRecoveryError::Stream)?,
            );
        }
        let listener = self.listener.as_mut().expect("listen was opened");
        let request_id = listener.request_id().clone();
        let event = match listener.next_event(cx).await {
            Ok(event) => event,
            Err(error) => {
                if listener.accepted_filter().is_none()
                    || !listener.recoverable_interruption(&error)
                {
                    return Err(HttpSubscriptionRecoveryError::Stream(error));
                }
                self.listener = None;
                client.clear_final_result_cache();
                if self.reconnections == self.policy.maximum_reconnections {
                    return Err(HttpSubscriptionRecoveryError::ReconnectionLimit);
                }
                self.reconnections += 1;
                let delay = self.policy.delay(self.reconnections);
                self.recovery = Some(PendingRecovery {
                    previous_request_id: request_id.clone(),
                    runtime_not_before: cx.now().saturating_add_nanos(delay.as_nanos() as u64),
                    wall_not_before: Instant::now() + delay,
                });
                return Ok(Some(HttpSubscriptionWatchEvent::ObservationGap {
                    previous_request_id: request_id,
                    reconnection_attempt: self.reconnections,
                }));
            }
        };
        match event {
            Some(ModernHttpSubscriptionListenEvent::Acknowledged { accepted_filter }) => {
                if let Some(recovery) = self.recovery.take() {
                    // Callers can fetch and cache results between ObservationGap
                    // and this acknowledgement. A change during that interval
                    // could not invalidate those results through this listener.
                    client.clear_final_result_cache();
                    Ok(Some(HttpSubscriptionWatchEvent::Recovered {
                        previous_request_id: recovery.previous_request_id,
                        request_id,
                        reconnection_attempt: self.reconnections,
                        accepted_filter,
                    }))
                } else {
                    Ok(Some(HttpSubscriptionWatchEvent::Stream {
                        request_id,
                        event: ModernHttpSubscriptionListenEvent::Acknowledged { accepted_filter },
                    }))
                }
            }
            Some(event) => {
                if let ModernHttpSubscriptionListenEvent::Notification(notification) = &event {
                    client
                        .final_result_cache
                        .invalidate_notification(notification);
                }
                if matches!(
                    event,
                    ModernHttpSubscriptionListenEvent::Terminal { .. }
                        | ModernHttpSubscriptionListenEvent::Cancelled { .. }
                ) {
                    self.finished = true;
                    self.listener = None;
                }
                Ok(Some(HttpSubscriptionWatchEvent::Stream {
                    request_id,
                    event,
                }))
            }
            None => {
                self.finished = true;
                self.listener = None;
                Ok(None)
            }
        }
    }
}

#[derive(Clone, Copy)]
struct WatchBudget {
    runtime_deadline: Time,
    wall_deadline: Instant,
}

impl WatchBudget {
    fn new(cx: &Cx, timeout: Duration) -> Result<Self, HttpSubscriptionRecoveryError> {
        let mut budget = Self {
            runtime_deadline: cx.now().saturating_add_nanos(timeout.as_nanos() as u64),
            wall_deadline: Instant::now()
                .checked_add(timeout)
                .ok_or(HttpSubscriptionRecoveryError::InvalidPolicy)?,
        };
        budget.tighten(cx, cx);
        Ok(budget)
    }

    fn tighten(&mut self, original: &Cx, caller: &Cx) {
        if let Some(deadline) = caller.budget().deadline {
            // Different callers may use different clock origins. Persist the
            // remaining duration in the observation owner's original clocks.
            let remaining = deadline.duration_since(caller.now());
            self.runtime_deadline = self
                .runtime_deadline
                .min(original.now().saturating_add_nanos(remaining));
            if let Some(wall_deadline) = Instant::now().checked_add(Duration::from_nanos(remaining))
            {
                self.wall_deadline = self.wall_deadline.min(wall_deadline);
            }
        }
    }

    fn check(
        self,
        original: &Cx,
        caller: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> Result<(), HttpSubscriptionRecoveryError> {
        if cancellation.is_cancel_requested()
            || original.is_cancel_requested()
            || caller.is_cancel_requested()
        {
            return Err(HttpSubscriptionRecoveryError::CallerCancelled);
        }
        if original.now() >= self.runtime_deadline
            || Instant::now() >= self.wall_deadline
            || [original, caller].into_iter().any(|cx| {
                cx.budget()
                    .deadline
                    .is_some_and(|deadline| cx.now() >= deadline)
            })
        {
            return Err(HttpSubscriptionRecoveryError::DeadlineExpired);
        }
        if original.checkpoint().is_err() || caller.checkpoint().is_err() {
            return Err(HttpSubscriptionRecoveryError::CallerCancelled);
        }
        Ok(())
    }

    fn remaining(self, original: &Cx, caller: &Cx) -> Duration {
        let mut remaining = self
            .wall_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_nanos(
                self.runtime_deadline.duration_since(original.now()),
            ));
        for cx in [original, caller] {
            if let Some(deadline) = cx.budget().deadline {
                remaining = remaining.min(Duration::from_nanos(deadline.duration_since(cx.now())));
            }
        }
        remaining
    }

    async fn guard<T>(
        self,
        original: &Cx,
        caller: &Cx,
        cancellation: &McpRequestCancellation,
        operation: impl Future<Output = T>,
    ) -> Result<T, HttpSubscriptionRecoveryError> {
        let mut operation = std::pin::pin!(operation);
        let mut cancelled = std::pin::pin!(cancellation.cancelled());
        let mut original_cancelled = std::pin::pin!(original.cancelled());
        let mut caller_cancelled = std::pin::pin!(caller.cancelled());
        let mut wake = with_caller(original, || {
            Box::pin(asupersync::time::sleep(
                original.now(),
                self.remaining(original, caller).min(CHECKPOINT_INTERVAL),
            ))
        });
        std::future::poll_fn(|task| {
            with_caller(caller, || {
                with_caller(original, || {
                    if let Err(error) = self.check(original, caller, cancellation) {
                        return Poll::Ready(Err(error));
                    }
                    if cancelled.as_mut().poll(task).is_ready()
                        || original_cancelled.as_mut().poll(task).is_ready()
                        || caller_cancelled.as_mut().poll(task).is_ready()
                    {
                        return Poll::Ready(Err(HttpSubscriptionRecoveryError::CallerCancelled));
                    }
                    let current = Cx::current().expect("subscription caller is installed");
                    if !current.capabilities().time || current.timer_driver().is_none() {
                        return Poll::Ready(Err(HttpSubscriptionRecoveryError::TimerUnavailable));
                    }
                    let result = operation.as_mut().poll(task);
                    if let Err(error) = self.check(original, caller, cancellation) {
                        return Poll::Ready(Err(error));
                    }
                    if result.is_pending() && wake.as_mut().poll(task).is_ready() {
                        wake.set(asupersync::time::sleep(
                            original.now(),
                            self.remaining(original, caller).min(CHECKPOINT_INTERVAL),
                        ));
                        task.waker().wake_by_ref();
                    }
                    result.map(Ok)
                })
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::thread;

    use asupersync::Budget;
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use asupersync::time::{TimerDriverHandle, VirtualClock};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        CanonicalHttpUrl, ClientBuilder, ClientProtocolPlan, FinalCacheResultSet, ProtocolPolicy,
        ResourceSubscriptionRelations, SubscriptionTimeoutPolicy,
    };

    enum Ending {
        Finite,
        Interrupted,
        AwaitClose,
    }

    struct Response {
        status: u16,
        events: String,
        ending: Ending,
    }

    type Reply = Box<dyn FnOnce(&Value) -> Response + Send>;
    type Requests = mpsc::Receiver<(String, Value)>;

    fn read_request(stream: &mut TcpStream) -> (String, Value) {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut block = [0_u8; 4096];
        let header_end = loop {
            let count = stream.read(&mut block).unwrap();
            assert_ne!(count, 0, "request ended before its HTTP headers");
            bytes.extend_from_slice(&block[..count]);
            if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let header = std::str::from_utf8(&bytes[..header_end])
            .unwrap()
            .to_owned();
        let length = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap();
        while bytes.len() < header_end + length {
            let count = stream.read(&mut block).unwrap();
            assert_ne!(count, 0, "request ended before its JSON body");
            bytes.extend_from_slice(&block[..count]);
        }
        (
            header,
            serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap(),
        )
    }

    fn response(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) {
        write!(stream,
            "HTTP/1.1 {status} Test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        ).unwrap();
        stream.flush().unwrap();
    }

    fn peer(replies: Vec<Reply>) -> (String, Requests, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let target = format!("http://{}/mcp", listener.local_addr().unwrap());
        let (sent, requests) = mpsc::channel();
        let join = thread::spawn(move || {
            let accept = || {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            return stream;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                Instant::now() < deadline,
                                "expected HTTP request did not arrive"
                            );
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => panic!("accept HTTP peer: {error}"),
                    }
                }
            };
            let mut discovery = accept();
            let (_, request) = read_request(&mut discovery);
            assert_eq!(request["method"], "server/discover");
            response(
                &mut discovery,
                200,
                "application/json",
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":0,"cacheScope":"private"}}"#,
            );
            drop(discovery);
            for reply in replies {
                let mut stream = accept();
                let (header, request) = read_request(&mut stream);
                assert_eq!(request["method"], "subscriptions/listen");
                let reply = reply(&request);
                sent.send((header, request)).unwrap();
                if matches!(reply.ending, Ending::Finite) {
                    response(
                        &mut stream,
                        reply.status,
                        "text/event-stream",
                        &reply.events,
                    );
                } else if matches!(reply.ending, Ending::Interrupted) {
                    // A fixed-length early EOF is a confirmed transport
                    // interruption in the native decoder. An unterminated
                    // chunked body is ambiguous with malformed chunk syntax
                    // and deliberately does not authorize recovery.
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", reply.events.len() + 1, reply.events).unwrap();
                    stream.flush().unwrap();
                } else {
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n", reply.events.len(), reply.events).unwrap();
                    stream.flush().unwrap();
                    if matches!(reply.ending, Ending::AwaitClose) {
                        let mut byte = [0];
                        match stream.read(&mut byte) {
                            Ok(0) => {}
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::ConnectionAborted
                                ) => {}
                            result => {
                                panic!("abandoned observer must close its own response: {result:?}")
                            }
                        }
                    }
                }
            }
        });
        (target, requests, join)
    }

    fn frame(value: Value) -> String {
        format!("data: {value}\n\n")
    }

    fn ack(id: &Value, accepted: Value) -> String {
        frame(
            json!({"jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
            "params":{"notifications":accepted, "_meta":{"io.modelcontextprotocol/subscriptionId":id}}}),
        )
    }

    fn terminal(id: &Value) -> String {
        frame(
            json!({"jsonrpc":"2.0", "id":id, "result":{"resultType":"complete",
            "_meta":{"io.modelcontextprotocol/subscriptionId":id}}}),
        )
    }

    fn disconnected(ending: Ending) -> Reply {
        Box::new(move |request| Response {
            status: 200,
            events: ack(&request["id"], json!({"toolsListChanged":true})),
            ending,
        })
    }

    fn connect(runtime: &Runtime, cx: &Cx, target: &str) -> HttpClient {
        connect_with_timeout(
            runtime,
            cx,
            target,
            SubscriptionTimeoutPolicy::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap(),
        )
    }

    fn connect_with_timeout(
        runtime: &Runtime,
        cx: &Cx,
        target: &str,
        timeout: SubscriptionTimeoutPolicy,
    ) -> HttpClient {
        let plan = ClientProtocolPlan::http(
            ProtocolPolicy::ModernOnly,
            Some(CanonicalHttpUrl::parse(target).unwrap()),
            None,
            None,
            "subscription-recovery".to_owned(),
            "subscription-recovery".to_owned(),
            "native-http".to_owned(),
            1,
            1,
            0,
        )
        .unwrap();
        runtime
            .block_on(
                ClientBuilder::new()
                    .protocol_plan(plan)
                    .subscription_timeout_policy(timeout)
                    .connect_http_client_with_cx(cx),
            )
            .unwrap()
    }

    fn policy(reconnections: usize) -> HttpSubscriptionRecoveryPolicy {
        HttpSubscriptionRecoveryPolicy::new(
            reconnections,
            Duration::from_secs(5),
            Duration::from_millis(1),
            Duration::from_millis(4),
        )
        .unwrap()
    }

    fn watch(
        client: &mut HttpClient,
        cx: &Cx,
        policy: HttpSubscriptionRecoveryPolicy,
    ) -> HttpSubscriptionWatch {
        client
            .watch_subscriptions_recovering(
                cx,
                SubscriptionFilter {
                    tools_list_changed: Some(true),
                    ..SubscriptionFilter::default()
                },
                SseLimits::new(4096, 8192, 32).unwrap(),
                policy,
            )
            .unwrap()
    }

    fn next(
        runtime: &Runtime,
        cx: &Cx,
        client: &mut HttpClient,
        watch: &mut HttpSubscriptionWatch,
    ) -> HttpSubscriptionWatchEvent {
        runtime
            .block_on(watch.next_event(cx, client))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn fresh_ack_recovers_boundary_disconnects_preserving_filters_relations_and_cache_fence() {
        for interrupted in [false, true] {
            let make_reply = |ending, complete| -> Reply {
                Box::new(move |request| {
                    let id = &request["id"];
                    let mut events = ack(
                        id,
                        json!({"toolsListChanged":true, "resourceSubscriptions":["data://parent"]}),
                    );
                    events.push_str(&frame(json!({"jsonrpc":"2.0", "method":"notifications/resources/updated",
                    "params":{"uri":"data://child", "_meta":{"io.modelcontextprotocol/subscriptionId":id}}})));
                    if complete {
                        events.push_str(&terminal(id));
                    }
                    Response {
                        status: 200,
                        events,
                        ending,
                    }
                })
            };
            let (target, requests, server) = peer(vec![
                make_reply(
                    if interrupted {
                        Ending::Interrupted
                    } else {
                        Ending::Finite
                    },
                    false,
                ),
                make_reply(Ending::Finite, true),
            ]);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &cx, &target);
            let requested = SubscriptionFilter {
                tools_list_changed: Some(true),
                prompts_list_changed: Some(true),
                resource_subscriptions: Some(vec!["data://parent".to_owned()]),
                ..SubscriptionFilter::default()
            };
            let mut watch = client
                .watch_subscriptions_recovering(
                    &cx,
                    SubscriptionListenRequest::new(requested.clone()).with_resource_relations(
                        ResourceSubscriptionRelations::new([("data://parent", "data://child")])
                            .unwrap(),
                    ),
                    SseLimits::new(4096, 8192, 32).unwrap(),
                    policy(2),
                )
                .unwrap();
            assert_eq!(watch.requested_filter(), &requested);
            assert!(
                matches!(next(&runtime, &cx, &mut client, &mut watch), HttpSubscriptionWatchEvent::Stream {
                request_id: RequestId::Number(2), event: ModernHttpSubscriptionListenEvent::Acknowledged { accepted_filter }
            } if accepted_filter.prompts_list_changed.is_none())
            );
            assert!(matches!(
                next(&runtime, &cx, &mut client, &mut watch),
                HttpSubscriptionWatchEvent::Stream {
                    event: ModernHttpSubscriptionListenEvent::Notification(_),
                    ..
                }
            ));
            let stale_generation = client
                .final_result_cache
                .begin_fetch(&FinalCacheResultSet::Tools);
            assert!(matches!(
                next(&runtime, &cx, &mut client, &mut watch),
                HttpSubscriptionWatchEvent::ObservationGap {
                    previous_request_id: RequestId::Number(2),
                    reconnection_attempt: 1
                }
            ));
            let gap_generation = client
                .final_result_cache
                .begin_fetch(&FinalCacheResultSet::Tools);
            assert_ne!(stale_generation, gap_generation);
            assert!(
                matches!(next(&runtime, &cx, &mut client, &mut watch), HttpSubscriptionWatchEvent::Recovered {
                previous_request_id: RequestId::Number(2), request_id: RequestId::Number(3),
                reconnection_attempt: 1, accepted_filter
            } if accepted_filter.prompts_list_changed.is_none())
            );
            assert_ne!(
                gap_generation,
                client
                    .final_result_cache
                    .begin_fetch(&FinalCacheResultSet::Tools),
                "fetches started during the observation gap must expire at recovery"
            );
            assert!(matches!(
                next(&runtime, &cx, &mut client, &mut watch),
                HttpSubscriptionWatchEvent::Stream {
                    request_id: RequestId::Number(3),
                    event: ModernHttpSubscriptionListenEvent::Notification(_)
                }
            ));
            assert!(matches!(
                next(&runtime, &cx, &mut client, &mut watch),
                HttpSubscriptionWatchEvent::Stream {
                    event: ModernHttpSubscriptionListenEvent::Terminal { .. },
                    ..
                }
            ));
            assert!(
                runtime
                    .block_on(watch.next_event(&cx, &mut client))
                    .unwrap()
                    .is_none()
            );
            server.join().unwrap();
            let requests: Vec<_> = requests.try_iter().collect();
            assert_eq!(requests.len(), 2);
            for (head, request) in requests {
                assert!(!head.to_ascii_lowercase().contains("last-event-id"));
                assert_eq!(
                    request["params"]["notifications"],
                    serde_json::to_value(&requested).unwrap()
                );
            }
        }
    }

    #[test]
    fn recovery_never_retries_malformed_truncated_or_widened_stream_records() {
        for tail in [
            "data: {not-json}\n\n",
            "data: {\"jsonrpc\":",
            "data: {}\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{\"notifications\":{\"promptsListChanged\":true},\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":3}}}\n\n",
        ] {
            let (target, requests, server) = peer(vec![
                disconnected(Ending::Finite),
                Box::new(move |request| {
                    let events = if tail.contains("promptsListChanged") {
                        tail.to_owned()
                    } else {
                        ack(&request["id"], json!({"toolsListChanged":true})) + tail
                    };
                    Response {
                        status: 200,
                        events,
                        ending: Ending::Finite,
                    }
                }),
            ]);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &cx, &target);
            let mut watch = watch(&mut client, &cx, policy(4));
            next(&runtime, &cx, &mut client, &mut watch);
            assert!(matches!(
                next(&runtime, &cx, &mut client, &mut watch),
                HttpSubscriptionWatchEvent::ObservationGap { .. }
            ));
            if !tail.contains("promptsListChanged") {
                assert!(matches!(
                    next(&runtime, &cx, &mut client, &mut watch),
                    HttpSubscriptionWatchEvent::Recovered { .. }
                ));
            }
            let error = runtime
                .block_on(watch.next_event(&cx, &mut client))
                .unwrap_err();
            match tail {
                "data: {not-json}\n\n" => assert!(matches!(
                    error,
                    HttpSubscriptionRecoveryError::Stream(
                        ModernHttpSubscriptionListenError::JsonRpcAdmission(_)
                    )
                )),
                tail if tail.contains("promptsListChanged") => assert!(matches!(
                    error,
                    HttpSubscriptionRecoveryError::Stream(
                        ModernHttpSubscriptionListenError::AcknowledgementFilterNotRequested { .. }
                    )
                )),
                _ => assert!(matches!(error,
                    HttpSubscriptionRecoveryError::Stream(ModernHttpSubscriptionListenError::EndOfStream { framing: Some(framing) })
                    if framing.discarded_partial_line || framing.discarded_pending_event)),
            }
            assert!(
                runtime
                    .block_on(watch.next_event(&cx, &mut client))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(watch.reconnection_attempts(), 1);
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), 2);
        }
    }

    #[test]
    fn recovery_stops_on_authorization_refusal_and_server_cancellation() {
        for authorization in [false, true] {
            let (target, requests, server) = peer(vec![
                disconnected(Ending::Finite),
                Box::new(move |request| {
                    if authorization {
                        Response {
                            status: 403,
                            events: "denied".to_owned(),
                            ending: Ending::Finite,
                        }
                    } else {
                        let id = &request["id"];
                        Response {
                            status: 200,
                            ending: Ending::Finite,
                            events: ack(id, json!({"toolsListChanged":true}))
                                + &frame(json!({
                                    "jsonrpc":"2.0", "method":"notifications/cancelled", "params":{
                                        "requestId":id, "_meta":{"io.modelcontextprotocol/subscriptionId":id}
                                    }
                                })),
                        }
                    }
                }),
            ]);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &cx, &target);
            let mut watch = watch(&mut client, &cx, policy(4));
            next(&runtime, &cx, &mut client, &mut watch);
            next(&runtime, &cx, &mut client, &mut watch);
            if authorization {
                assert!(matches!(
                    runtime.block_on(watch.next_event(&cx, &mut client)),
                    Err(HttpSubscriptionRecoveryError::Stream(
                        ModernHttpSubscriptionListenError::Executor(
                            crate::http_executor::ModernHttpExecutorError::ExpectedSseResponse {
                                actual: crate::http_executor::ModernHttpResponseKind::HttpFailure,
                            }
                        )
                    ))
                ));
            } else {
                assert!(matches!(
                    next(&runtime, &cx, &mut client, &mut watch),
                    HttpSubscriptionWatchEvent::Recovered { .. }
                ));
                assert!(matches!(
                    next(&runtime, &cx, &mut client, &mut watch),
                    HttpSubscriptionWatchEvent::Stream {
                        event: ModernHttpSubscriptionListenEvent::Cancelled { .. },
                        ..
                    }
                ));
            }
            assert!(
                runtime
                    .block_on(watch.next_event(&cx, &mut client))
                    .unwrap()
                    .is_none()
            );
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), 2);
        }
    }

    #[test]
    fn acknowledged_replacements_do_not_refund_cumulative_attempts() {
        let (target, requests, server) = peer(vec![
            disconnected(Ending::Finite),
            disconnected(Ending::Finite),
            disconnected(Ending::Finite),
        ]);
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let mut client = connect(&runtime, &cx, &target);
        let mut watch = watch(&mut client, &cx, policy(2));
        next(&runtime, &cx, &mut client, &mut watch);
        for attempt in 1..=2 {
            assert!(
                matches!(next(&runtime, &cx, &mut client, &mut watch), HttpSubscriptionWatchEvent::ObservationGap {
                reconnection_attempt, ..
            } if reconnection_attempt == attempt)
            );
            assert!(
                matches!(next(&runtime, &cx, &mut client, &mut watch), HttpSubscriptionWatchEvent::Recovered {
                reconnection_attempt, ..
            } if reconnection_attempt == attempt)
            );
        }
        assert!(matches!(
            runtime.block_on(watch.next_event(&cx, &mut client)),
            Err(HttpSubscriptionRecoveryError::ReconnectionLimit)
        ));
        assert_eq!(watch.reconnection_attempts(), 2);
        server.join().unwrap();
        let ids: Vec<_> = requests
            .try_iter()
            .map(|(_, request)| request["id"].clone())
            .collect();
        assert_eq!(ids, vec![json!(2), json!(3), json!(4)]);
    }

    #[test]
    fn idle_recovery_requires_an_intact_sse_record_boundary() {
        for partial in [false, true] {
            let initial: Reply = Box::new(move |request| Response {
                status: 200,
                events: ack(&request["id"], json!({"toolsListChanged":true}))
                    + if partial { "data: {" } else { "" },
                ending: Ending::AwaitClose,
            });
            let mut replies = vec![initial];
            if !partial {
                replies.push(Box::new(|request| Response {
                    status: 200,
                    events: ack(&request["id"], json!({"toolsListChanged":true}))
                        + &terminal(&request["id"]),
                    ending: Ending::Finite,
                }));
            }
            let (target, requests, server) = peer(replies);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect_with_timeout(
                &runtime,
                &cx,
                &target,
                SubscriptionTimeoutPolicy::new(Duration::from_millis(100), Duration::from_secs(3))
                    .unwrap(),
            );
            let mut watch = watch(&mut client, &cx, policy(2));
            next(&runtime, &cx, &mut client, &mut watch);
            if partial {
                assert!(matches!(
                    runtime.block_on(watch.next_event(&cx, &mut client)),
                    Err(HttpSubscriptionRecoveryError::Stream(
                        ModernHttpSubscriptionListenError::Executor(
                            crate::http_executor::ModernHttpExecutorError::Timeout(
                                crate::RequestTimeoutSource::Idle
                            )
                        )
                    ))
                ));
                assert_eq!(watch.reconnection_attempts(), 0);
            } else {
                assert!(matches!(
                    next(&runtime, &cx, &mut client, &mut watch),
                    HttpSubscriptionWatchEvent::ObservationGap { .. }
                ));
                assert!(matches!(
                    next(&runtime, &cx, &mut client, &mut watch),
                    HttpSubscriptionWatchEvent::Recovered { .. }
                ));
                next(&runtime, &cx, &mut client, &mut watch);
            }
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), if partial { 1 } else { 2 });
        }
    }

    #[test]
    fn an_unacknowledged_initial_or_replacement_stream_never_authorizes_recovery() {
        for replacement in [false, true] {
            let empty: Reply = Box::new(|_| Response {
                status: 200,
                events: ": no acknowledgement\n\n".to_owned(),
                ending: Ending::Finite,
            });
            let replies = if replacement {
                vec![disconnected(Ending::Finite), empty]
            } else {
                vec![empty]
            };
            let (target, requests, server) = peer(replies);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &cx, &target);
            let mut watch = watch(&mut client, &cx, policy(4));
            if replacement {
                next(&runtime, &cx, &mut client, &mut watch);
                assert!(matches!(
                    next(&runtime, &cx, &mut client, &mut watch),
                    HttpSubscriptionWatchEvent::ObservationGap { .. }
                ));
            }
            assert!(matches!(
                runtime.block_on(watch.next_event(&cx, &mut client)),
                Err(HttpSubscriptionRecoveryError::Stream(
                    ModernHttpSubscriptionListenError::EndOfStream { .. }
                ))
            ));
            assert_eq!(watch.reconnection_attempts(), usize::from(replacement));
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), 1 + usize::from(replacement));
        }
    }

    #[test]
    fn cancellation_and_original_timeout_stop_backoff_before_another_request() {
        for cancel in [false, true] {
            let (target, requests, server) = peer(vec![disconnected(Ending::Finite)]);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &cx, &target);
            let mut watch = watch(
                &mut client,
                &cx,
                HttpSubscriptionRecoveryPolicy::new(
                    2,
                    Duration::from_millis(250),
                    Duration::from_secs(1),
                    Duration::from_secs(1),
                )
                .unwrap(),
            );
            next(&runtime, &cx, &mut client, &mut watch);
            next(&runtime, &cx, &mut client, &mut watch);
            if cancel {
                watch.cancellation_handle().cancel();
            }
            let later_caller = runtime.request_cx_with_budget(Budget::INFINITE);
            let result = runtime.block_on(watch.next_event(&later_caller, &mut client));
            assert!(matches!(
                (cancel, result),
                (true, Err(HttpSubscriptionRecoveryError::CallerCancelled))
                    | (false, Err(HttpSubscriptionRecoveryError::DeadlineExpired))
            ));
            assert!(!cx.is_cancel_requested());
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), 1);
        }
    }

    #[test]
    fn abandoning_a_polled_read_or_backoff_permanently_closes_the_observer() {
        for backoff in [false, true] {
            let (target, requests, server) = peer(vec![disconnected(if backoff {
                Ending::Finite
            } else {
                Ending::AwaitClose
            })]);
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &cx, &target);
            let mut watch = watch(
                &mut client,
                &cx,
                HttpSubscriptionRecoveryPolicy::new(
                    2,
                    Duration::from_secs(5),
                    Duration::from_secs(1),
                    Duration::from_secs(1),
                )
                .unwrap(),
            );
            next(&runtime, &cx, &mut client, &mut watch);
            if backoff {
                next(&runtime, &cx, &mut client, &mut watch);
            }
            let generation = client
                .final_result_cache
                .begin_fetch(&FinalCacheResultSet::Tools);
            {
                let mut event = Box::pin(watch.next_event(&cx, &mut client));
                runtime.block_on(std::future::poll_fn(|task| {
                    assert!(event.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                }));
            }
            assert_ne!(
                generation,
                client
                    .final_result_cache
                    .begin_fetch(&FinalCacheResultSet::Tools)
            );
            assert!(matches!(
                runtime.block_on(watch.next_event(&cx, &mut client)),
                Err(HttpSubscriptionRecoveryError::Closed)
            ));
            assert!(!cx.is_cancel_requested());
            watch.close();
            assert!(
                runtime
                    .block_on(watch.next_event(&cx, &mut client))
                    .unwrap()
                    .is_none()
            );
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), 1);
        }
    }

    #[test]
    fn parked_backoff_observes_both_callers_and_owns_foreign_wake_and_drop_authority() {
        use std::sync::Mutex;
        use std::task::{Context, Wake, Waker};

        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        struct ObserveWake {
            owner: Cx,
            wakes: Arc<Mutex<Vec<[bool; 3]>>>,
            drops: Arc<Mutex<Vec<[bool; 3]>>>,
        }

        impl ObserveWake {
            fn authority(&self) -> [bool; 3] {
                let current = Cx::current().expect("wake/drop has caller context");
                [
                    current.task_id() == self.owner.task_id()
                        && current.region_id() == self.owner.region_id(),
                    current.capabilities().entropy,
                    current.timer_driver().is_some(),
                ]
            }
        }

        impl Wake for ObserveWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.wakes.lock().unwrap().push(self.authority());
            }
        }

        impl Drop for ObserveWake {
            fn drop(&mut self) {
                self.drops.lock().unwrap().push(self.authority());
            }
        }

        for cancel_original in [false, true] {
            let (target, requests, server) = peer(vec![disconnected(Ending::Finite)]);
            let clock = Arc::new(VirtualClock::new());
            let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
            let runtime = RuntimeBuilder::current_thread()
                .with_timer_driver(timer)
                .build()
                .unwrap();
            let original = runtime.request_cx_with_budget(Budget::INFINITE);
            let later = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut client = connect(&runtime, &original, &target);
            let mut watch = watch(
                &mut client,
                &original,
                HttpSubscriptionRecoveryPolicy::new(
                    2,
                    Duration::from_secs(5),
                    Duration::from_secs(2),
                    Duration::from_secs(2),
                )
                .unwrap(),
            );
            next(&runtime, &original, &mut client, &mut watch);
            next(&runtime, &original, &mut client, &mut watch);
            let wakes = Arc::new(Mutex::new(Vec::new()));
            let drops = Arc::new(Mutex::new(Vec::new()));
            let waker = || {
                Waker::from(Arc::new(ObserveWake {
                    owner: original.clone(),
                    wakes: Arc::clone(&wakes),
                    drops: Arc::clone(&drops),
                }))
            };
            // This host has neither the owner's identity nor a timer driver.
            let host = Cx::for_testing();
            host.set_cancel_requested(true);
            let _foreign_host = Cx::set_current(Some(host));
            let mut event = Box::pin(watch.next_event(&later, &mut client));
            let first = waker();
            assert!(
                event
                    .as_mut()
                    .poll(&mut Context::from_waker(&first))
                    .is_pending()
            );
            drop(first);
            let restricted = Cx::push_restriction(CapSet::<true, true, false, true, true>::MASK);
            let second = waker();
            assert!(
                event
                    .as_mut()
                    .poll(&mut Context::from_waker(&second))
                    .is_pending()
            );
            drop(restricted);
            drop(second);
            assert_eq!(*drops.lock().unwrap(), vec![[true, false, true]]);
            // No runtime/timer is driven between these polls. Only the
            // original or explicitly supplied caller cancellation can wake it.
            if cancel_original {
                original.cancel_with(
                    asupersync::CancelKind::User,
                    Some("original observation owner"),
                );
            } else {
                later.cancel_with(asupersync::CancelKind::User, Some("current event caller"));
            }
            assert_eq!(*wakes.lock().unwrap(), vec![[true, false, true]]);
            assert!(matches!(
                event.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(HttpSubscriptionRecoveryError::CallerCancelled))
            ));
            drop(event);
            assert_eq!(
                *drops.lock().unwrap(),
                vec![[true, false, true], [true, false, true]],
            );
            // Removed registrations must not retain or wake the departed host.
            if cancel_original {
                later.cancel_with(
                    asupersync::CancelKind::User,
                    Some("after observation closed"),
                );
            } else {
                original.cancel_with(
                    asupersync::CancelKind::User,
                    Some("after observation closed"),
                );
            }
            assert_eq!(*wakes.lock().unwrap(), vec![[true, false, true]]);
            assert!(watch.state.is_none());
            server.join().unwrap();
            assert_eq!(requests.try_iter().count(), 1);
        }
    }

    #[test]
    fn a_resumed_narrower_host_ceiling_stays_with_the_recovered_listener() {
        use std::task::{Context, Waker};

        use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

        let (target, _requests, server) = peer(vec![
            disconnected(Ending::Finite),
            Box::new(|request| Response {
                status: 200,
                events: ack(&request["id"], json!({"toolsListChanged":true}))
                    + &terminal(&request["id"]),
                ending: Ending::Finite,
            }),
        ]);
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let runtime = RuntimeBuilder::current_thread()
            .with_timer_driver(timer)
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let mut client = connect(&runtime, &cx, &target);
        let mut watch = watch(
            &mut client,
            &cx,
            HttpSubscriptionRecoveryPolicy::new(
                2,
                Duration::from_secs(5),
                Duration::from_millis(100),
                Duration::from_millis(100),
            )
            .unwrap(),
        );
        next(&runtime, &cx, &mut client, &mut watch);
        next(&runtime, &cx, &mut client, &mut watch);
        let _foreign_host = Cx::set_current(Some(Cx::for_testing()));
        let mut event = Box::pin(watch.next_event(&cx, &mut client));
        assert!(
            event
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let restricted = Cx::push_restriction(CapSet::<true, true, false, true, true>::MASK);
        assert!(
            event
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(restricted);
        clock.advance(100_000_000);
        assert!(matches!(
            runtime.block_on(event).unwrap().unwrap(),
            HttpSubscriptionWatchEvent::Recovered { .. }
        ));
        assert!(!watch.state.as_ref().unwrap().caller.capabilities().entropy);
        assert!(cx.capabilities().entropy);
        assert!(matches!(
            next(&runtime, &cx, &mut client, &mut watch),
            HttpSubscriptionWatchEvent::Stream {
                event: ModernHttpSubscriptionListenEvent::Terminal { .. },
                ..
            }
        ));
        server.join().unwrap();
    }

    #[test]
    fn original_virtual_deadline_and_cancellation_cannot_be_replaced_by_a_later_caller() {
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let runtime = RuntimeBuilder::current_thread()
            .with_timer_driver(timer)
            .build()
            .unwrap();
        let original = runtime.request_cx_with_budget(Budget::INFINITE);
        let later = runtime.request_cx_with_budget(Budget::INFINITE);
        let cancellation = McpRequestCancellation::new();
        let budget = WatchBudget::new(&original, Duration::from_secs(1)).unwrap();
        clock.advance(1_000_000_000);
        assert!(matches!(
            budget.check(&original, &later, &cancellation),
            Err(HttpSubscriptionRecoveryError::DeadlineExpired)
        ));
        let budget = WatchBudget::new(&original, Duration::from_secs(1)).unwrap();
        original.set_cancel_requested(true);
        assert!(matches!(
            budget.check(&original, &later, &cancellation),
            Err(HttpSubscriptionRecoveryError::CallerCancelled)
        ));
        assert!(!later.is_cancel_requested());
    }

    #[test]
    fn a_tighter_later_deadline_permanently_narrows_the_observation_budget() {
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let runtime = RuntimeBuilder::current_thread()
            .with_timer_driver(timer)
            .build()
            .unwrap();
        let original = runtime.request_cx_with_budget(Budget::INFINITE);
        let shorter = runtime
            .request_cx_with_budget(Budget::INFINITE.with_deadline(Time::from_nanos(200_000_000)));
        let wider = runtime.request_cx_with_budget(Budget::INFINITE);
        let cancellation = McpRequestCancellation::new();
        let mut budget = WatchBudget::new(&original, Duration::from_secs(1)).unwrap();
        budget.tighten(&original, &shorter);
        budget.check(&original, &shorter, &cancellation).unwrap();
        clock.advance(200_000_000);
        budget.tighten(&original, &wider);
        assert!(matches!(
            budget.check(&original, &wider, &cancellation),
            Err(HttpSubscriptionRecoveryError::DeadlineExpired)
        ));
    }

    #[test]
    fn a_foreign_client_cannot_drive_or_invalidate_another_observer() {
        let (target, requests, server) = peer(vec![Box::new(|request| Response {
            status: 200,
            events: ack(&request["id"], json!({"toolsListChanged":true}))
                + &terminal(&request["id"]),
            ending: Ending::Finite,
        })]);
        let (other_target, other_requests, other_server) = peer(Vec::new());
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let mut client = connect(&runtime, &cx, &target);
        let mut foreign = connect(&runtime, &cx, &other_target);
        let mut watch = watch(&mut client, &cx, policy(2));
        let generation = foreign
            .final_result_cache
            .begin_fetch(&FinalCacheResultSet::Tools);
        assert!(matches!(
            runtime.block_on(watch.next_event(&cx, &mut foreign)),
            Err(HttpSubscriptionRecoveryError::WrongClient)
        ));
        assert_eq!(
            generation,
            foreign
                .final_result_cache
                .begin_fetch(&FinalCacheResultSet::Tools)
        );
        assert!(matches!(
            next(&runtime, &cx, &mut client, &mut watch),
            HttpSubscriptionWatchEvent::Stream {
                event: ModernHttpSubscriptionListenEvent::Acknowledged { .. },
                ..
            }
        ));
        next(&runtime, &cx, &mut client, &mut watch);
        server.join().unwrap();
        other_server.join().unwrap();
        assert_eq!(requests.try_iter().count(), 1);
        assert_eq!(other_requests.try_iter().count(), 0);
    }
}
