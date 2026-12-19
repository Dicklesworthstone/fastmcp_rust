//! Incremental subscription ownership on the existing Memory ingress driver.

#![allow(clippy::wildcard_imports)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, Weak};

use fastmcp_protocol::{
    CompleteResult, CorrelationKey, FinalSubscriptionsListenResult, ServerNotification,
    SubscriptionFilter,
};

use super::*;
use crate::execution::ExecutionTerminalReason;
use crate::{
    ResourceSubscriptionRelations, SubscriptionListenRequest, SubscriptionTimeoutPolicy,
    validate_subscription_acknowledgement_filter, validate_subscription_notification_filter,
};

const SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";
const MAX_SUBSCRIPTIONS: usize = 64;
const MAX_QUEUED_EVENTS: usize = 256;
const MAX_EVENT_SOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_QUEUED_EVENT_BYTES: usize = 9 * 1024 * 1024;
const MAX_CONNECTION_QUEUED_EVENT_BYTES: usize = 64 * 1024 * 1024;

/// Encoded-source accounting for all listener queues on one connection. The
/// transport owns its admitted source separately; this reservation precedes
/// the additional typed event allocation retained by a subscription handle.
#[derive(Debug, Default)]
struct SubscriptionQueueBudget {
    bytes: AtomicUsize,
}

impl SubscriptionQueueBudget {
    fn reserve(self: &Arc<Self>, bytes: usize) -> McpResult<SubscriptionEventReservation> {
        let mut retained = self.bytes.load(Ordering::Acquire);
        loop {
            let next = retained
                .checked_add(bytes)
                .filter(|next| *next <= MAX_CONNECTION_QUEUED_EVENT_BYTES)
                .ok_or_else(|| {
                    McpError::invalid_request(
                        "Memory connection subscription event byte bound exceeded",
                    )
                })?;
            match self.bytes.compare_exchange_weak(
                retained,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(SubscriptionEventReservation {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(current) => retained = current,
            }
        }
    }
}

/// A non-cloneable charge follows one retained event through queue ownership.
/// Dropping an execution, a rejected decode, or a discarded queue releases the
/// same charge; transferring the event to its caller ends framework ownership.
#[derive(Debug)]
struct SubscriptionEventReservation {
    budget: Arc<SubscriptionQueueBudget>,
    bytes: usize,
}

impl Drop for SubscriptionEventReservation {
    fn drop(&mut self) {
        let retained = self.budget.bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        debug_assert!(
            retained >= self.bytes,
            "subscription byte charge released twice"
        );
    }
}

/// One independently owned, bounded Memory subscription.
///
/// The handle retains partial ingress when its event future is dropped. Dropping
/// the handle itself cancels only this listen request and queues its cancellation
/// control for the next drive. No background task or second reader is created.
pub struct MemorySubscriptionExecution {
    owner: Arc<()>,
    request_id: RequestId,
    state: Arc<Mutex<SubscriptionState>>,
    executor: MemoryExecutor,
}

impl std::fmt::Debug for MemorySubscriptionExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never lock the listener or expose its queued events and results.
        f.debug_struct("MemorySubscriptionExecution")
            .field("request_id", self.request_id())
            .finish_non_exhaustive()
    }
}

impl MemorySubscriptionExecution {
    /// The exact listen request ID published to the peer.
    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// The exact accepted filter, once its acknowledgement has been admitted.
    /// Inactive `false` and empty categories remain visible in this snapshot.
    #[must_use]
    pub fn accepted_filter(&self) -> Option<SubscriptionFilter> {
        lock(&self.state).accepted.clone()
    }

    /// The successful complete result after its terminal event has been read.
    ///
    /// A valid peer cancellation also yields `Terminal`, but leaves this `None`:
    /// cancellation is never represented as a fabricated successful completion.
    /// Local cancellation, expiry, and protocol failure return an error instead.
    #[must_use]
    pub fn terminal_result(&self) -> Option<CompleteResult<FinalSubscriptionsListenResult>> {
        lock(&self.state).terminal_result.clone()
    }

    /// Takes one event already admitted by this connection's receive driver.
    ///
    /// This performs no I/O and does not acquire receive custody. A proxy can
    /// drain this listener while an ordinary request owns the shared client.
    /// A driver must still receive and correlate the peer's frames; `None`
    /// means no event is currently available, including after `Terminal` was
    /// consumed. This method does not register a wakeup or start a background
    /// task.
    ///
    /// The same deadlines, cancellation precedence and one-time terminal
    /// consumption as [`MemoryClient::next_subscription_event`] apply. A
    /// stopped waiter retires a pending listener before returning queued data.
    /// Cancellation control is queued for the connection's next drive turn.
    pub fn try_next_event(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> McpResult<Option<MemorySubscriptionEvent>> {
        let maintenance = self.executor.poll_timeouts_at(cx, Instant::now());
        let event = {
            let mut state = lock(&self.state);
            state.check_waiter(&self.executor, cx, cancellation)?;
            state.take_event(&self.executor, Ok(()))?
        };
        match event {
            SubscriptionPoll::Event(event) => Ok(Some(event)),
            SubscriptionPoll::Finished => Ok(None),
            SubscriptionPoll::Pending => {
                maintenance?;
                Ok(None)
            }
        }
    }
}

/// One admitted event owned by an exact Memory listen request.
#[derive(Debug)]
pub enum MemorySubscriptionEvent {
    /// The peer's accepted subset and the requested categories it did not accept.
    Acknowledged {
        /// Exact acknowledged filter, without broadening local authority.
        accepted: SubscriptionFilter,
        /// Requested active categories or identities omitted by the peer.
        unsupported: SubscriptionFilter,
    },
    /// A catalog or resource event admitted by this listener's accepted filter.
    Notification(Box<ServerNotification>),
    /// An exact-source Tasks snapshot for an explicitly accepted Task ID.
    #[cfg(feature = "tasks")]
    Task(Box<crate::FinalTaskStatusNotification>),
    /// The peer completed or cancelled this listener. This is yielded once;
    /// inspect [`MemorySubscriptionExecution::terminal_result`] to distinguish
    /// successful completion from cancellation-only termination.
    Terminal,
}

#[derive(Debug)]
struct SubscriptionState {
    inner: RequestExecution<ExternalMemoryTransport>,
    request: CoreRequest,
    requested: SubscriptionFilter,
    accepted: Option<SubscriptionFilter>,
    resource_relations: ResourceSubscriptionRelations,
    // Tuple drop order releases the retained payload before its byte charge.
    events: VecDeque<(MemorySubscriptionEvent, SubscriptionEventReservation)>,
    event_bytes: usize,
    queue_budget: Arc<SubscriptionQueueBudget>,
    terminal_result: Option<CompleteResult<FinalSubscriptionsListenResult>>,
    finished: bool,
}

fn lock(state: &Mutex<SubscriptionState>) -> MutexGuard<'_, SubscriptionState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

enum SubscriptionPoll {
    Pending,
    Event(MemorySubscriptionEvent),
    Finished,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubscriptionDrive {
    UntilEvent,
    SingleTurn,
    Proxy,
}

impl SubscriptionState {
    fn reserve_event(&self, source_bytes: usize) -> McpResult<SubscriptionEventReservation> {
        let bytes = self.event_bytes.checked_add(source_bytes).ok_or_else(|| {
            McpError::invalid_request("Memory subscription event byte bound exceeded")
        })?;
        if self.events.len() >= MAX_QUEUED_EVENTS || bytes > MAX_QUEUED_EVENT_BYTES {
            return Err(McpError::invalid_request(
                "Memory subscription event queue is full",
            ));
        }
        self.queue_budget.reserve(source_bytes)
    }

    fn queue(&mut self, event: MemorySubscriptionEvent, reservation: SubscriptionEventReservation) {
        self.event_bytes += reservation.bytes;
        self.events.push_back((event, reservation));
    }

    fn clear_events(&mut self) {
        self.events.clear();
        self.event_bytes = 0;
    }

    fn discard_failed_events(&mut self) {
        if !self.events.is_empty() && self.inner.subscription_event_status().is_err() {
            self.clear_events();
        }
    }

    fn check_waiter(
        &mut self,
        executor: &MemoryExecutor,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> McpResult<()> {
        // A consumed outcome has nothing left to cancel. For a pending owner,
        // cancellation wins over queued data but not a prior terminal election.
        if !self.finished && checkpoint(cx, cancellation).is_err() {
            let cancelled = executor.cancel(cx, &mut self.inner);
            if self.inner.terminal_error().is_none() {
                cancelled?;
            }
        }
        self.discard_failed_events();
        Ok(())
    }

    fn take_event(
        &mut self,
        executor: &MemoryExecutor,
        cleanup: McpResult<()>,
    ) -> McpResult<SubscriptionPoll> {
        if self.finished {
            return cleanup.map(|()| SubscriptionPoll::Finished);
        }
        let reason = match self.inner.subscription_event_status() {
            Ok(reason) => reason,
            Err(error) => {
                self.clear_events();
                self.finished = true;
                // Consume the elected failure once and preserve the executor's
                // distinction between expired and already consumed receipts.
                let failure = executor.try_take_response(&mut self.inner).err();
                return Err(failure.unwrap_or(error));
            }
        };
        // A listener failure wins over a sibling's cleanup failure. Otherwise
        // report failed cleanup without spending any elected event or receipt.
        cleanup?;
        if let Some((event, reservation)) = self.events.pop_front() {
            self.event_bytes -= reservation.bytes;
            drop(reservation);
            return Ok(SubscriptionPoll::Event(event));
        }
        let response = match executor.try_take_response_with_raw_result(&mut self.inner) {
            Ok(response) => response,
            Err(error) => {
                self.finished = true;
                // Expiry between the status check and consumption must not
                // turn a missing receipt into a successful teardown.
                if reason == Some(ExecutionTerminalReason::PeerSubscriptionTeardown)
                    && error.code == McpErrorCode::RequestCancelled
                {
                    return Ok(SubscriptionPoll::Event(MemorySubscriptionEvent::Terminal));
                }
                return Err(error);
            }
        };
        let Some((response, source)) = response else {
            return Ok(SubscriptionPoll::Pending);
        };
        self.finished = true;
        let (result, _) = decode_response(&self.request, response, source.as_deref(), false)?;
        let CoreResult::Final(FinalCoreResult::SubscriptionsListen {
            result,
            subscription_id,
            ..
        }) = result
        else {
            return Err(McpError::invalid_request(
                "Memory subscription returned another method's result",
            ));
        };
        if !subscription_id.correlates_with(self.inner.request_id()) {
            return Err(McpError::invalid_request(
                "Memory subscription terminal ID does not match its listener",
            ));
        }
        if self.accepted.is_none() {
            return Err(McpError::invalid_request(
                "Memory subscription completed before acknowledgement",
            ));
        }
        self.terminal_result = Some(result);
        Ok(SubscriptionPoll::Event(MemorySubscriptionEvent::Terminal))
    }
}

/// Weak registrations let handle Drop remain the sole lifetime owner. The map
/// never allocates request IDs, retains dropped owners, or drives any I/O.
#[derive(Debug, Default)]
pub(super) struct MemorySubscriptionRegistry {
    owners: HashMap<CorrelationKey, Weak<Mutex<SubscriptionState>>>,
    // Unread terminal queues have no routing authority or active listener
    // slot. Track them weakly until their receipt expires. Generations break
    // ties when multiple receipts have the same clock reading.
    retired_queues: BTreeMap<(Instant, u64), Weak<Mutex<SubscriptionState>>>,
    queue_budget: Arc<SubscriptionQueueBudget>,
    catalog_generations: [u64; 3],
    // The same ingress owner admits notifications during ordinary reads,
    // subscription waits and send-capacity waits. Keeping the connection's
    // cache here makes every accepted invalidation fence outstanding fills.
    pub(super) final_result_cache: crate::FinalResultCache,
}

impl MemorySubscriptionRegistry {
    pub(super) fn queued_event_bytes(&self) -> usize {
        self.queue_budget.bytes.load(Ordering::Acquire)
    }

    fn reclaim_retired_queues(&mut self) {
        self.retired_queues.retain(|_, retired| {
            retired.upgrade().is_some_and(|owner| {
                let mut state = lock(&owner);
                state.discard_failed_events();
                !state.events.is_empty()
            })
        });
    }

    // Deadlines are fixed when the executor elects a terminal outcome.
    // A normal drive only needs to visit queues whose receipts are due.
    fn discard_expired_queues(&mut self, now: Instant) {
        while let Some(entry) = self.retired_queues.first_entry()
            && entry.key().0 <= now
        {
            if let Some(owner) = entry.remove().upgrade() {
                lock(&owner).clear_events();
            }
        }
    }

    /// Releases data belonging to cancelled or failed executions. Queues with
    /// an already elected successful or peer-teardown terminal outcome remain
    /// readable through their handles, including after connection close.
    pub(super) fn discard_failed_events(&mut self) {
        if self.queued_event_bytes() == 0 {
            self.retired_queues.clear();
            return;
        }
        if !self.retired_queues.is_empty() {
            self.discard_expired_queues(Instant::now());
        }
        for owner in self.owners.values().filter_map(Weak::upgrade) {
            lock(&owner).discard_failed_events();
        }
    }

    /// Observes catalog changes without consuming any listener's event queue.
    pub(super) fn catalog_generation(&self, method: &str) -> u64 {
        match method {
            "tools/list" => self.catalog_generations[0],
            "resources/list" | "resources/templates/list" => self.catalog_generations[1],
            "prompts/list" => self.catalog_generations[2],
            _ => 0,
        }
    }

    /// Called only on the ordinary ingress path after subscription routing has
    /// declined the frame. A valid unsolicited catalog/resource event
    /// invalidates cached results while remaining in the executor's queue.
    pub(super) fn observe_unowned_catalog_frame(&mut self, frame: &ReceivedTransportFrame) {
        let JsonRpcMessage::Request(request) = frame.message() else {
            return;
        };
        if request.id.is_some()
            || !matches!(
                request.method.as_str(),
                "notifications/tools/list_changed"
                    | "notifications/resources/list_changed"
                    | "notifications/prompts/list_changed"
                    | "notifications/resources/updated"
            )
            || request
                .params
                .as_ref()
                .and_then(|params| params.get("_meta"))
                .and_then(|meta| meta.get(SUBSCRIPTION_ID))
                .is_some()
        {
            return;
        }
        if let Ok(notification) = ServerNotification::decode(request) {
            self.observe_change(&notification);
        }
    }

    fn observe_change(&mut self, notification: &ServerNotification) {
        self.final_result_cache.invalidate_notification(notification);
        let generation = match notification {
            ServerNotification::ToolsListChanged(_) => &mut self.catalog_generations[0],
            ServerNotification::ResourcesListChanged(_) => &mut self.catalog_generations[1],
            ServerNotification::PromptsListChanged(_) => &mut self.catalog_generations[2],
            _ => return,
        };
        // A bounded traversal cannot receive 2^64 events. Wrapping preserves
        // the next change at MAX instead of permanently saturating the signal.
        *generation = generation.wrapping_add(1);
    }

    fn ensure_capacity(&mut self) -> McpResult<()> {
        // Compact before adding registrations, bounding cleanup by the
        // executor's retained receipts even if callers drop handles in bulk.
        self.reclaim_retired_queues();
        self.owners.retain(|_, registration| {
            registration.upgrade().is_some_and(|owner| {
                let mut state = lock(&owner);
                if !state.finished && state.inner.is_pending_subscription() {
                    return true;
                }
                if !state.events.is_empty() {
                    if let Some(deadline) = state.inner.subscription_queue_deadline() {
                        let key = (deadline, state.inner.generation());
                        self.retired_queues.insert(key, registration.clone());
                    } else {
                        state.clear_events();
                    }
                }
                false
            })
        });
        if self.owners.len() >= MAX_SUBSCRIPTIONS {
            return Err(McpError::invalid_params(
                "Memory client subscription owner bound exceeded",
            ));
        }
        Ok(())
    }

    /// Routes only an exact owner named by this already-admitted wire frame.
    /// Unknown/retired subscription traffic is discarded at arrival and cannot
    /// acquire ownership if the request allocator reaches that ID in the future.
    pub(super) fn route(
        &mut self,
        executor: &MemoryExecutor,
        cx: &Cx,
        frame: &ReceivedTransportFrame,
        received_at: Instant,
    ) -> McpResult<bool> {
        let JsonRpcMessage::Request(request) = frame.message() else {
            return Ok(false);
        };
        if request.id.is_some() {
            return Ok(false);
        }
        let method = request.method.as_str();
        if !matches!(
            method,
            "notifications/subscriptions/acknowledged"
                | "notifications/tools/list_changed"
                | "notifications/resources/list_changed"
                | "notifications/prompts/list_changed"
                | "notifications/resources/updated"
                | "notifications/tasks"
                | "notifications/cancelled"
        ) {
            // Ordinary progress/log traffic never refreshes subscription idle.
            return Ok(false);
        }
        let metadata_id = request
            .params
            .as_ref()
            .and_then(|params| params.get("_meta"))
            .and_then(|meta| meta.get(SUBSCRIPTION_ID));
        let request_id =
            metadata_id.and_then(|value| serde_json::from_value::<RequestId>(value.clone()).ok());
        let owner = request_id
            .as_ref()
            .and_then(|id| id.correlation_key().ok())
            .and_then(|key| self.owners.get(&key))
            .and_then(Weak::upgrade);
        let Some(owner) = owner else {
            if method == "notifications/cancelled" && metadata_id.is_none() {
                // A requestId cannot stand in for the required subscription
                // metadata. Refuse this exact known owner without touching any
                // sibling named by malformed or contradictory peer metadata.
                let owner = request
                    .params
                    .as_ref()
                    .and_then(|params| params.get("requestId"))
                    .and_then(|value| serde_json::from_value::<RequestId>(value.clone()).ok())
                    .and_then(|id| id.correlation_key().ok())
                    .and_then(|key| self.owners.get(&key))
                    .and_then(Weak::upgrade);
                if let Some(owner) = owner {
                    let mut state = lock(&owner);
                    if !state.finished && state.inner.accepts_subscription_frame() {
                        let failed = executor.fail_subscription(
                            cx,
                            &mut state.inner,
                            McpError::invalid_request(
                                "Memory peer subscription cancellation omitted its subscription ID",
                            ),
                        );
                        state.discard_failed_events();
                        failed?;
                    }
                    return Ok(true);
                }
            }
            return Ok(metadata_id.is_some()
                || method == "notifications/subscriptions/acknowledged"
                || method == "notifications/tasks");
        };
        // A detached reader can consume its receipt ahead of the deadline.
        // Reclaim before an otherwise valid frame loses its reservation.
        if method != "notifications/cancelled"
            && !self.retired_queues.is_empty()
            && frame.source().len()
                > MAX_CONNECTION_QUEUED_EVENT_BYTES.saturating_sub(self.queued_event_bytes())
        {
            self.reclaim_retired_queues();
        }
        let mut state = lock(&owner);
        if state.finished || !state.inner.accepts_subscription_frame() {
            return Ok(true);
        }
        let result = admit_notification(self, &mut state, executor, cx, frame, received_at);
        if let Err(error) = result {
            let failed = executor.fail_subscription(cx, &mut state.inner, error);
            state.discard_failed_events();
            failed?;
        }
        Ok(true)
    }
}

fn admit_notification(
    registry: &mut MemorySubscriptionRegistry,
    state: &mut SubscriptionState,
    executor: &MemoryExecutor,
    cx: &Cx,
    frame: &ReceivedTransportFrame,
    received_at: Instant,
) -> McpResult<()> {
    let JsonRpcMessage::Request(request) = frame.message() else {
        unreachable!("subscription router only admits notifications");
    };
    // Reject oversized data before decoding or trusting any cache effect.
    // Teardown has a reserved executor terminal slot independent of data.
    let source_bytes = frame.source().len();
    if request.method != "notifications/cancelled" && source_bytes > MAX_EVENT_SOURCE_BYTES {
        return Err(McpError::invalid_request(
            "Memory subscription event source byte bound exceeded",
        ));
    }
    if request.method == "notifications/tasks" {
        #[cfg(feature = "tasks")]
        {
            // Task results can be large and have no cache invalidation role.
            let reservation = state.reserve_event(source_bytes)?;
            let accepted = state.accepted.as_ref().ok_or_else(|| {
                McpError::invalid_request("Memory Task event preceded subscription acknowledgement")
            })?;
            let notification: crate::FinalTaskStatusNotification =
                serde_json::from_slice(frame.source()).map_err(|_| {
                    McpError::invalid_request("Memory subscription received an invalid Task event")
                })?;
            let accepted_ids = fastmcp_protocol::task_subscription_ids(accepted)
                .map_err(|_| McpError::invalid_request("Invalid accepted Memory Tasks filter"))?;
            if accepted_ids.as_ref().is_none_or(|ids| {
                !ids.iter()
                    .any(|id| id == &notification.params.task.base().task_id)
            }) {
                return Err(McpError::invalid_request(
                    "Memory subscription received an unaccepted Task ID",
                ));
            }
            state.queue(
                MemorySubscriptionEvent::Task(Box::new(notification)),
                reservation,
            );
            executor.record_subscription_activity(&state.inner, received_at)?;
            return Ok(());
        }
        #[cfg(not(feature = "tasks"))]
        return Err(McpError::invalid_request(
            "Memory Tasks subscription events require the Tasks feature",
        ));
    }
    let invalid = || {
        McpError::invalid_request("Memory subscription received an invalid server notification")
    };
    let decode = || ServerNotification::decode(request).map_err(|_| invalid());
    match request.method.as_str() {
        "notifications/subscriptions/acknowledged" => {
            let reservation = state.reserve_event(source_bytes)?;
            let ServerNotification::SubscriptionsAcknowledged(acknowledgement) = decode()? else {
                return Err(invalid());
            };
            if state.accepted.is_some() {
                return Err(McpError::invalid_request(
                    "Memory subscription received a duplicate acknowledgement",
                ));
            }
            // Core false/empty filters are semantically inactive. Preserve the
            // exact peer filter for callers while sharing the existing subset
            // validator for every category that can actually admit an event.
            validate_subscription_acknowledgement_filter(
                &active_filter(&state.requested),
                &active_filter(&acknowledgement.notifications),
            )?;
            let accepted = acknowledgement.notifications;
            let unsupported = unsupported_filter(&state.requested, &accepted)?;
            state.queue(
                MemorySubscriptionEvent::Acknowledged {
                    accepted: accepted.clone(),
                    unsupported,
                },
                reservation,
            );
            state.accepted = Some(accepted);
            executor.record_subscription_activity(&state.inner, received_at)?;
        }
        "notifications/cancelled" => {
            let ServerNotification::Cancelled(cancellation) = decode()? else {
                return Err(invalid());
            };
            if state.accepted.is_none() {
                return Err(McpError::invalid_request(
                    "Memory subscription cancellation preceded acknowledgement",
                ));
            }
            if !cancellation
                .request_id
                .correlates_with(state.inner.request_id())
            {
                return Err(McpError::invalid_request(
                    "Memory subscription cancellation request ID does not match its owner",
                ));
            }
            executor.accept_subscription_teardown(cx, &mut state.inner)?;
        }
        _ => {
            let accepted = state.accepted.as_ref().ok_or_else(|| {
                McpError::invalid_request("Memory event preceded subscription acknowledgement")
            })?;
            // Reserve before decoding, but defer any delivery error until
            // the bounded notification has been checked for cache effects.
            let reservation = state.reserve_event(source_bytes);
            let notification = decode()?;
            validate_subscription_notification_filter(
                &notification,
                accepted,
                &state.resource_relations,
            )?;
            // The peer's change is authoritative once the live owner and
            // its accepted filter match. Local delivery pressure must not
            // allow replay or an in-flight fill of the pre-change result.
            registry.observe_change(&notification);
            let reservation = reservation?;
            state.queue(
                MemorySubscriptionEvent::Notification(Box::new(notification)),
                reservation,
            );
            executor.record_subscription_activity(&state.inner, received_at)?;
        }
    }
    Ok(())
}

fn active_filter(filter: &SubscriptionFilter) -> SubscriptionFilter {
    let mut filter = filter.clone();
    for enabled in [
        &mut filter.prompts_list_changed,
        &mut filter.resources_list_changed,
        &mut filter.tools_list_changed,
    ] {
        if *enabled == Some(false) {
            *enabled = None;
        }
    }
    if filter
        .resource_subscriptions
        .as_ref()
        .is_some_and(Vec::is_empty)
    {
        filter.resource_subscriptions = None;
    }
    #[cfg(feature = "tasks")]
    if filter
        .additional
        .get(fastmcp_protocol::TASK_SUBSCRIPTION_IDS_KEY)
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        filter
            .additional
            .remove(fastmcp_protocol::TASK_SUBSCRIPTION_IDS_KEY);
    }
    filter
}

#[cfg_attr(not(feature = "tasks"), allow(clippy::unnecessary_wraps))]
fn unsupported_filter(
    requested: &SubscriptionFilter,
    accepted: &SubscriptionFilter,
) -> McpResult<SubscriptionFilter> {
    let missing =
        |requested, accepted| (requested == Some(true) && accepted != Some(true)).then_some(true);
    let mut unsupported = SubscriptionFilter {
        prompts_list_changed: missing(
            requested.prompts_list_changed,
            accepted.prompts_list_changed,
        ),
        resources_list_changed: missing(
            requested.resources_list_changed,
            accepted.resources_list_changed,
        ),
        tools_list_changed: missing(requested.tools_list_changed, accepted.tools_list_changed),
        ..SubscriptionFilter::default()
    };
    if let Some(requested_uris) = &requested.resource_subscriptions {
        let missing: Vec<_> = requested_uris
            .iter()
            .filter(|uri| {
                accepted
                    .resource_subscriptions
                    .as_ref()
                    .is_none_or(|accepted| !accepted.contains(uri))
            })
            .cloned()
            .collect();
        if !missing.is_empty() {
            unsupported.resource_subscriptions = Some(missing);
        }
    }
    for (key, value) in &requested.additional {
        #[cfg(feature = "tasks")]
        if key == fastmcp_protocol::TASK_SUBSCRIPTION_IDS_KEY {
            let requested_ids = fastmcp_protocol::task_subscription_ids(requested)
                .map_err(|_| McpError::invalid_params("Invalid requested Memory Tasks filter"))?
                .unwrap_or_default();
            let accepted_ids = fastmcp_protocol::task_subscription_ids(accepted)
                .map_err(|_| McpError::invalid_request("Invalid accepted Memory Tasks filter"))?
                .unwrap_or_default();
            let missing: Vec<_> = requested_ids
                .into_iter()
                .filter(|id| !accepted_ids.contains(id))
                .collect();
            if !missing.is_empty() {
                fastmcp_protocol::set_task_subscription_ids(&mut unsupported, missing).map_err(
                    |_| McpError::invalid_request("Invalid unsupported Memory Tasks filter"),
                )?;
            }
            continue;
        }
        if accepted.additional.get(key) != Some(value) {
            unsupported.additional.insert(key.clone(), value.clone());
        }
    }
    Ok(unsupported)
}

impl MemoryClient {
    /// Opens one bounded listener with independent idle and absolute deadlines.
    ///
    /// Subscription lifetime is separate from ordinary request timeouts. Up to
    /// 64 listeners share the existing reader, each retaining at most 256 events
    /// and 9 MiB of encoded event source. Individual events are bounded at
    /// 8 MiB, and all listener queues on this connection share a 64 MiB budget.
    /// These data limits are independent of the smaller cancellation-control
    /// queue. An overflowing listener is cancelled individually; other listeners
    /// and requests continue normally. Reservations are released when an event
    /// is handed to its caller or its queue is discarded or dropped.
    pub async fn subscribe(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        notifications: impl Into<SubscriptionListenRequest>,
    ) -> McpResult<MemorySubscriptionExecution> {
        self.subscribe_with_timeout_policy(
            cx,
            cancellation,
            notifications,
            SubscriptionTimeoutPolicy::default(),
        )
        .await
    }

    /// Opens a listener with explicit bounded, post-publication lifetimes.
    ///
    /// Only accepted acknowledgements and filter-admitted events refresh idle.
    /// Absolute lifetime, the originating caller, and its cancellation token
    /// remain authoritative when another request drives this connection.
    pub async fn subscribe_with_timeout_policy(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        notifications: impl Into<SubscriptionListenRequest>,
        timeout_policy: SubscriptionTimeoutPolicy,
    ) -> McpResult<MemorySubscriptionExecution> {
        self.subscribe_admitted(cx, cancellation, notifications, timeout_policy, None)
            .await
    }

    /// Opens a listener with admitted request-local gateway metadata.
    ///
    /// Identity, reverse capabilities and log preferences apply only to this
    /// listener. Local protocol and trace policy remain authoritative. Task ID
    /// filters require explicit negotiated Tasks and its empty-settings
    /// advertisement; other extension claims are rejected before publication.
    pub async fn subscribe_with_metadata(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        notifications: impl Into<SubscriptionListenRequest>,
        timeout_policy: SubscriptionTimeoutPolicy,
        metadata: FinalRequestMeta,
    ) -> McpResult<MemorySubscriptionExecution> {
        self.subscribe_admitted(
            cx,
            cancellation,
            notifications,
            timeout_policy,
            Some(metadata),
        )
        .await
    }

    async fn subscribe_admitted(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        notifications: impl Into<SubscriptionListenRequest>,
        timeout_policy: SubscriptionTimeoutPolicy,
        metadata: Option<FinalRequestMeta>,
    ) -> McpResult<MemorySubscriptionExecution> {
        self.ensure_open()?;
        checkpoint(cx, cancellation)?;
        timeout_policy.validate()?;
        let (requested, resource_relations) = notifications.into().into_parts()?;
        let advertise_tasks = requested.additional.contains_key("taskIds");
        #[cfg(not(feature = "tasks"))]
        if advertise_tasks {
            return Err(McpError::invalid_params(
                "Memory Tasks subscription filters require the Tasks feature",
            ));
        }
        #[cfg(feature = "tasks")]
        if advertise_tasks {
            fastmcp_protocol::task_subscription_ids(&requested).map_err(|_| {
                McpError::invalid_params("Invalid Memory Tasks subscription filter")
            })?;
            if !self.tasks_active() {
                return Err(McpError::invalid_params(
                    "Memory Tasks subscription filters require explicit negotiated Tasks",
                ));
            }
        }
        self.poll_timeouts(cx)?;
        self.subscriptions.ensure_capacity()?;
        let parameters = serde_json::json!({ "notifications": requested });
        let parameters = match metadata {
            Some(metadata) => {
                self.parameters_with_proxy_metadata(parameters, metadata, advertise_tasks)?
            }
            None => self.parameters_with_tasks(parameters, advertise_tasks)?,
        };
        let request = CoreRequest::decode(
            ProtocolEra::Modern2026,
            "subscriptions/listen",
            Some(&parameters),
        )
        .map_err(|_| McpError::invalid_params("Invalid Memory subscription request"))?;
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| McpError::internal_error("Memory request IDs exhausted"))?;
        let mut wire = JsonRpcRequest::new("subscriptions/listen", Some(parameters), self.next_id);
        self.sender.check_request(&wire)?;
        let deadline = Instant::now() + SEND_ADMISSION_TIMEOUT;
        let deferred = self.sender.is_stdio();
        let inner = loop {
            self.flush_controls(cx, cancellation, deadline).await?;
            let mut io = self.io_turn(cx);
            let executor = io.executor;
            let (permit, _) = reserve_capacity(&mut io, cancellation, deadline).await?;
            let committed = if deferred {
                executor.prepare_external(
                    cx,
                    cancellation,
                    wire,
                    ExternalExecutionPolicy::Subscription(timeout_policy),
                    |message| permit.send(message),
                )?
            } else {
                executor.execute_external_subscription(
                    cx,
                    cancellation,
                    wire,
                    timeout_policy,
                    |message| permit.send(message),
                )?
            };
            match committed {
                ControlFlow::Continue(unsent) => wire = unsent,
                ControlFlow::Break(inner) => break inner,
            }
        };
        let request_id = inner.request_id().clone();
        let key = request_id
            .correlation_key()
            .expect("executor admitted the request ID");
        let state = Arc::new(Mutex::new(SubscriptionState {
            inner,
            request,
            requested,
            accepted: None,
            resource_relations,
            events: VecDeque::new(),
            event_bytes: 0,
            queue_budget: Arc::clone(&self.subscriptions.queue_budget),
            terminal_result: None,
            finished: false,
        }));
        self.subscriptions
            .owners
            .insert(key, Arc::downgrade(&state));
        // Install the listener before awaiting a native write. An
        // acknowledgement may arrive while the writer is flushing.
        self.flush_staged(cx, cancellation, deadline).await?;
        if deferred {
            self.executor
                .confirm_external_commit(&mut lock(&state).inner)?;
        }
        self.next_id = next_id;
        Ok(MemorySubscriptionExecution {
            owner: Arc::clone(&self.owner),
            request_id,
            state,
            executor: self.executor.clone(),
        })
    }

    /// Drives the shared connection until this listener has one admitted event.
    ///
    /// Dropping this future preserves the handle and all partially admitted
    /// events. Local cancellation or timeout yields one error, peer completion
    /// or cancellation yields one `Terminal`, and later reads return `None`.
    /// A stopped current waiter retires a pending listener before buffered
    /// events are returned. An already elected terminal outcome is preserved.
    pub async fn next_subscription_event(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemorySubscriptionExecution,
    ) -> McpResult<Option<MemorySubscriptionEvent>> {
        self.next_subscription_event_inner(
            cx,
            cancellation,
            execution,
            SubscriptionDrive::UntilEvent,
        )
        .await
    }

    /// Performs at most one bounded receive turn for this listener.
    ///
    /// Takes an already queued event without I/O, yielding between ready
    /// batches. Otherwise drives one frame or the native checkpoint interval
    /// and yields `None` if no event is ready. For a synchronous queue check
    /// use [`MemorySubscriptionExecution::try_next_event`].
    /// A pending listener remains active, retaining its original deadlines and
    /// any partial byte-stream input. This lets a shared owner release its lock
    /// between turns so sibling Task updates, reads and cancellation can run.
    /// Peer completion is still reported once as `Terminal`; subsequent calls
    /// also return `None`. Use the terminal event to distinguish completion
    /// from a quiet turn.
    pub async fn poll_subscription_event(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemorySubscriptionExecution,
    ) -> McpResult<Option<MemorySubscriptionEvent>> {
        self.next_subscription_event_inner(
            cx,
            cancellation,
            execution,
            SubscriptionDrive::SingleTurn,
        )
        .await
    }

    /// Performs one receive turn for a proxy that owns the shared driver.
    ///
    /// Unlike a direct poll, this settles deferred controls even for buffered
    /// events. Dropping the wait during cleanup leaves the event or terminal
    /// receipt with the listener for the next wait.
    pub async fn poll_subscription_event_for_proxy(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemorySubscriptionExecution,
    ) -> McpResult<Option<MemorySubscriptionEvent>> {
        self.next_subscription_event_inner(cx, cancellation, execution, SubscriptionDrive::Proxy)
            .await
    }

    async fn next_subscription_event_inner(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        execution: &mut MemorySubscriptionExecution,
        drive: SubscriptionDrive,
    ) -> McpResult<Option<MemorySubscriptionEvent>> {
        self.ensure_subscription_owner(execution)?;
        let mut drove_once = false;
        loop {
            // Reconcile the original owner before a stopped waiter can elect
            // generic cancellation, just as try_next_event does.
            let maintenance = self.poll_timeouts(cx);
            // A sibling can retire during receive. Settle its control before
            // dequeue, with no listener lock held across the await. Cleanup
            // can itself admit frames, so recheck the waiter afterwards.
            let cleanup = if drive == SubscriptionDrive::Proxy {
                lock(&execution.state).check_waiter(&self.executor, cx, cancellation)?;
                let cleanup = self.flush_deferred_controls(cx).await;
                // The flush polls deadlines through its final control check.
                // Release any reservations that expired while it was parked.
                self.subscriptions.discard_failed_events();
                cleanup
            } else {
                Ok(())
            };
            let event = {
                let io = self.io_turn(cx);
                let mut state = lock(&execution.state);
                state.check_waiter(io.executor, cx, cancellation)?;
                let queued = !state.events.is_empty();
                if queued && io.drive_batch.is_full() && cleanup.is_ok() {
                    None
                } else {
                    io.drive_batch.turns += usize::from(queued);
                    Some(state.take_event(io.executor, cleanup)?)
                }
            };
            let Some(event) = event else {
                // Keep the reservation with the listener while suspended.
                // Release its lock and recheck cancellation before dequeue.
                self.drive_batch.yield_now().await;
                continue;
            };
            match event {
                SubscriptionPoll::Event(event) => return Ok(Some(event)),
                SubscriptionPoll::Finished => return Ok(None),
                SubscriptionPoll::Pending => {}
            }
            maintenance?;
            self.ensure_open()?;
            if drive != SubscriptionDrive::UntilEvent && drove_once {
                return Ok(None);
            }
            drove_once = true;
            if let Err(error) = self.drive_once(cx, cancellation).await {
                if lock(&execution.state).inner.terminal_reason().is_some() {
                    continue;
                }
                if error.code == McpErrorCode::RequestCancelled {
                    let io = self.io_turn(cx);
                    let mut state = lock(&execution.state);
                    let cancelled = io.executor.cancel(cx, &mut state.inner);
                    if state.inner.terminal_error().is_none() {
                        cancelled?;
                    }
                    continue;
                }
                return Err(error);
            }
        }
    }

    /// Elects local cancellation without awaiting channel or event capacity.
    /// Its id-only cancellation control is committed by the next shared drive.
    pub fn cancel_subscription(
        &mut self,
        cx: &Cx,
        execution: &mut MemorySubscriptionExecution,
    ) -> McpResult<()> {
        self.ensure_subscription_owner(execution)?;
        let io = self.io_turn(cx);
        let mut state = lock(&execution.state);
        if !state.finished {
            let cancelled = io.executor.cancel(cx, &mut state.inner);
            state.discard_failed_events();
            cancelled?;
        }
        Ok(())
    }

    fn ensure_subscription_owner(&self, execution: &MemorySubscriptionExecution) -> McpResult<()> {
        if !Arc::ptr_eq(&self.owner, &execution.owner) {
            return Err(McpError::invalid_params(
                "Memory subscription belongs to a different client",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_transport::memory::create_memory_transport_pair_with_capacity;
    use serde_json::json;

    use super::*;
    use crate::memory::tests::poll_pending;

    fn run<F: Future<Output = ()>>(test: impl FnOnce(Cx) -> F) {
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            asupersync::time::timeout(cx.now(), Duration::from_secs(8), test(cx))
                .await
                .expect("Memory subscriptions must progress on the caller runtime");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    fn info() -> ClientInfo {
        ClientInfo {
            name: "memory-subscriptions".into(),
            version: "1".into(),
        }
    }

    fn response(id: i64, result: Value) -> JsonRpcMessage {
        JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), result))
    }

    fn notification(method: &str, id: i64, mut params: Value) -> JsonRpcMessage {
        params.as_object_mut().unwrap().insert(
            "_meta".into(),
            json!({"io.modelcontextprotocol/subscriptionId": id}),
        );
        JsonRpcMessage::Request(JsonRpcRequest::notification(method, Some(params)))
    }

    fn acknowledgement(id: i64, filter: Value) -> JsonRpcMessage {
        notification(
            "notifications/subscriptions/acknowledged",
            id,
            json!({"notifications": filter}),
        )
    }

    fn tools_filter() -> SubscriptionFilter {
        SubscriptionFilter {
            tools_list_changed: Some(true),
            ..SubscriptionFilter::default()
        }
    }

    async fn receive(cx: &Cx, peer: &mut MemoryTransport, method: &str) -> JsonRpcRequest {
        let JsonRpcMessage::Request(request) = peer.recv_async(cx).await.unwrap() else {
            panic!("expected a Memory client request");
        };
        assert_eq!(request.method, method);
        request
    }

    async fn connected(cx: &Cx) -> (MemoryClient, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
        peer.send_async(
            cx,
            &response(
                1,
                json!({
                    "resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {}, "ttlMs": 0, "cacheScope": "private",
                }),
            ),
        )
        .await
        .unwrap();
        let client = MemoryClient::builder(info())
            .connect(cx, transport)
            .await
            .unwrap();
        receive(cx, &mut peer, "server/discover").await;
        (client, peer)
    }

    #[cfg(feature = "tasks")]
    async fn connected_tasks(cx: &Cx) -> (MemoryClient, MemoryTransport) {
        let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
        peer.send_async(
            cx,
            &response(
                1,
                json!({
                    "resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {"extensions": {"io.modelcontextprotocol/tasks": {}}},
                    "ttlMs": 0, "cacheScope": "private",
                }),
            ),
        )
        .await
        .unwrap();
        let client = MemoryClient::builder(info())
            .with_tasks()
            .connect(cx, transport)
            .await
            .unwrap();
        receive(cx, &mut peer, "server/discover").await;
        (client, peer)
    }

    #[cfg(feature = "tasks")]
    async fn open_task(
        cx: &Cx,
        client: &mut MemoryClient,
        peer: &mut MemoryTransport,
        token: &McpRequestCancellation,
    ) -> MemorySubscriptionExecution {
        let filter = json!({"taskIds": ["task-a"]});
        let mut owner = client
            .subscribe(
                cx,
                token,
                serde_json::from_value::<SubscriptionFilter>(filter.clone()).unwrap(),
            )
            .await
            .unwrap();
        let request = receive(cx, peer, "subscriptions/listen").await;
        let Some(RequestId::Number(id)) = request.id else {
            panic!("the Memory client must allocate a numeric listen ID");
        };
        peer.send_async(cx, &acknowledgement(id, filter))
            .await
            .unwrap();
        assert!(matches!(
            client
                .next_subscription_event(cx, token, &mut owner)
                .await
                .unwrap(),
            Some(MemorySubscriptionEvent::Acknowledged { .. })
        ));
        owner
    }

    #[cfg(feature = "tasks")]
    fn completed_task_event(id: i64, payload_bytes: usize) -> JsonRpcMessage {
        notification(
            "notifications/tasks",
            id,
            json!({
                "taskId": "task-a", "status": "completed",
                "createdAt": "2026-07-28T12:00:00.000Z",
                "lastUpdatedAt": "2026-07-28T12:00:01.000Z", "ttlMs": 60_000,
                "result": {"content": [{"type": "text", "text": "x".repeat(payload_bytes)}]},
            }),
        )
    }

    #[test]
    fn memory_subscription_shared_byte_reservations_release_exactly_once() {
        let budget = Arc::new(SubscriptionQueueBudget::default());
        let first = budget
            .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES - 1)
            .unwrap();
        assert!(budget.reserve(2).is_err());
        assert_eq!(
            budget.bytes.load(Ordering::Acquire),
            MAX_CONNECTION_QUEUED_EVENT_BYTES - 1
        );
        let last = budget.reserve(1).unwrap();
        assert!(budget.reserve(1).is_err());
        drop(first);
        let replacement = budget
            .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES - 1)
            .unwrap();
        assert_eq!(
            budget.bytes.load(Ordering::Acquire),
            MAX_CONNECTION_QUEUED_EVENT_BYTES
        );
        drop(last);
        drop(replacement);
        assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
    }

    async fn open(
        cx: &Cx,
        client: &mut MemoryClient,
        peer: &mut MemoryTransport,
        cancellation: &McpRequestCancellation,
    ) -> MemorySubscriptionExecution {
        let owner = client
            .subscribe(cx, cancellation, tools_filter())
            .await
            .unwrap();
        let request = receive(cx, peer, "subscriptions/listen").await;
        assert_eq!(request.id.as_ref(), Some(owner.request_id()));
        owner
    }

    async fn ordinary_survives(cx: &Cx, client: &mut MemoryClient, peer: &mut MemoryTransport) {
        let token = McpRequestCancellation::new();
        let mut request = client
            .execute_core(cx, &token, "tools/list", json!({}))
            .await
            .unwrap();
        let wire = receive(cx, peer, "tools/list").await;
        peer.send_async(
            cx,
            &JsonRpcMessage::Response(JsonRpcResponse::success(
                wire.id.unwrap(),
                json!({"resultType":"complete", "tools":[], "ttlMs":0, "cacheScope":"private"}),
            )),
        )
        .await
        .unwrap();
        assert!(matches!(
            client.next_event(cx, &token, &mut request).await.unwrap(),
            Some(MemoryRequestEvent::Result(result))
                if matches!(*result, CoreResult::Final(FinalCoreResult::ToolsList { .. })),
        ));
    }

    #[test]
    fn memory_subscription_checks_outbound_limit_before_capacity() {
        use crate::memory::tests::{assert_immediate_size_error, bounded_client};

        run(|cx| async move {
            let discovery = json!({
                "resultType":"complete", "supportedVersions":["2026-07-28"],
                "capabilities":{}, "ttlMs":0, "cacheScope":"private",
            });
            let (mut client, mut peer) =
                bounded_client(&cx, MemoryClient::builder(info()), discovery, 1024).await;
            let live = McpRequestCancellation::new();
            let first = client.subscribe(&cx, &live, tools_filter()).await.unwrap();
            let original = client.executor.pending_records();
            let filter = |n| SubscriptionFilter {
                resource_subscriptions: Some(vec![format!("urn:example:{}", "x".repeat(n))]),
                ..SubscriptionFilter::default()
            };
            assert_immediate_size_error(client.subscribe(&cx, &live, filter(1024))).await;
            assert_eq!(client.next_id, 3);
            assert_eq!(client.executor.pending_records(), original);
            assert_eq!(client.subscriptions.owners.len(), 1);
            assert!(!client.executor.has_external_controls(&cx).unwrap());

            let wire = receive(&cx, &mut peer, "subscriptions/listen").await;
            assert_eq!(wire.id.as_ref(), Some(first.request_id()));
            let second = client.subscribe(&cx, &live, filter(1)).await.unwrap();
            assert_eq!(second.request_id(), &RequestId::Number(3));
            let wire = receive(&cx, &mut peer, "subscriptions/listen").await;
            assert_eq!(wire.id.as_ref(), Some(second.request_id()));
            assert_eq!(wire.params.unwrap()["notifications"], json!(filter(1)));
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_subscription_queued_reads_preserve_cancellation_and_terminal_precedence() {
        run(|cx| async move {
            for terminal_elected in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let cancelled = McpRequestCancellation::new();
                let mut owner = open(&cx, &mut client, &mut peer, &cancelled).await;
                let mut sibling = open(&cx, &mut client, &mut peer, &live).await;
                peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                    .await
                    .unwrap();
                assert!(owner.try_next_event(&cx, &live).unwrap().is_none());
                client.drive_once(&cx, &live).await.unwrap();
                assert!(matches!(
                    owner.try_next_event(&cx, &live).unwrap(),
                    Some(MemorySubscriptionEvent::Acknowledged { .. })
                ));
                peer.send_async(
                    &cx,
                    &notification("notifications/tools/list_changed", 2, json!({})),
                )
                .await
                .unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                assert!(sibling.try_next_event(&cx, &live).unwrap().is_none());
                if terminal_elected {
                    peer.send_async(
                        &cx,
                        &response(
                            2,
                            json!({"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":2}}),
                        ),
                    )
                    .await
                    .unwrap();
                    client.drive_once(&cx, &live).await.unwrap();
                }
                cancelled.cancel();
                if terminal_elected {
                    assert!(matches!(
                        owner.try_next_event(&cx, &cancelled).unwrap(),
                        Some(MemorySubscriptionEvent::Notification(_))
                    ));
                    assert!(matches!(
                        owner.try_next_event(&cx, &cancelled).unwrap(),
                        Some(MemorySubscriptionEvent::Terminal)
                    ));
                    assert!(owner.terminal_result().is_some());
                } else {
                    assert_eq!(
                        owner.try_next_event(&cx, &cancelled).unwrap_err().code,
                        McpErrorCode::RequestCancelled,
                    );
                    assert!(lock(&owner.state).events.is_empty());
                    client.flush_deferred_controls(&cx).await.unwrap();
                    let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                    assert_eq!(control.params.unwrap()["requestId"], 2);
                }
                assert!(owner.try_next_event(&cx, &live).unwrap().is_none());
                assert!(sibling.try_next_event(&cx, &live).unwrap().is_none());
                assert!(!live.is_cancel_requested());
                ordinary_survives(&cx, &mut client, &mut peer).await;
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_subscription_bounded_poll_yields_silent_listener_to_siblings() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut metadata = FinalRequestMeta::new(ClientCapabilities::default());
            metadata.client_info = Some(
                serde_json::from_value(json!({
                    "name": "listener-caller", "version": "3",
                }))
                .unwrap(),
            );
            metadata
                .additional_metadata
                .insert(SUBSCRIPTION_ID.to_owned(), json!(999));
            let mut owner = client
                .subscribe_with_metadata(
                    &cx,
                    &token,
                    tools_filter(),
                    SubscriptionTimeoutPolicy::default(),
                    metadata,
                )
                .await
                .unwrap();
            let request = receive(&cx, &mut peer, "subscriptions/listen").await;
            assert_eq!(request.id, Some(RequestId::Number(2)));
            let parameters = request.params.unwrap();
            assert_eq!(
                parameters["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                "listener-caller"
            );
            assert!(parameters["_meta"].get(SUBSCRIPTION_ID).is_none());
            assert!(
                asupersync::time::timeout(
                    cx.now(),
                    Duration::from_millis(500),
                    client.poll_subscription_event(&cx, &token, &mut owner),
                )
                .await
                .expect("a silent listener yields its receive turn")
                .unwrap()
                .is_none()
            );
            assert!(owner.accepted_filter().is_none());
            assert!(owner.terminal_result().is_none());
            assert!(!token.is_cancel_requested());
            assert_eq!(client.executor.pending_records().len(), 1);

            ordinary_survives(&cx, &mut client, &mut peer).await;
            peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged": true})))
                .await
                .unwrap();
            assert!(matches!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Acknowledged { .. })
            ));
            assert!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
            peer.send_async(
                &cx,
                &response(
                    2,
                    json!({
                        "resultType": "complete", "_meta": {(SUBSCRIPTION_ID): 2},
                    }),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Terminal)
            ));
            assert!(owner.terminal_result().is_some());
            assert!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
            client.close(&cx).unwrap();
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_tasks_subscription_bounded_turn_allows_metadata_update_and_terminal_event() {
        run(|cx| async move {
            let (mut client, mut peer) = connected_tasks(&cx).await;
            let token = McpRequestCancellation::new();
            let mut metadata = FinalRequestMeta::new(ClientCapabilities {
                roots: Some(fastmcp_protocol::RootsCapability::default()),
                extensions: Some(BTreeMap::from([(
                    TASKS_EXTENSION_NAME.to_owned(),
                    json!({}),
                )])),
                ..ClientCapabilities::default()
            });
            metadata.client_info = Some(
                serde_json::from_value(json!({
                    "name": "task-listener-caller", "version": "3",
                }))
                .unwrap(),
            );
            let filter: SubscriptionFilter =
                serde_json::from_value(json!({"taskIds": ["task-a"]})).unwrap();
            let mut owner = client
                .subscribe_with_metadata(
                    &cx,
                    &token,
                    filter,
                    SubscriptionTimeoutPolicy::default(),
                    metadata.clone(),
                )
                .await
                .unwrap();
            let wire = receive(&cx, &mut peer, "subscriptions/listen").await;
            let parameters = wire.params.unwrap();
            assert_eq!(
                parameters["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                "task-listener-caller"
            );
            assert_eq!(
                parameters["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"],
                json!({(TASKS_EXTENSION_NAME): {}})
            );
            peer.send_async(&cx, &acknowledgement(2, json!({"taskIds": ["task-a"]})))
                .await
                .unwrap();
            assert!(matches!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Acknowledged { .. })
            ));
            let snapshot = json!({
                "taskId": "task-a", "status": "input_required",
                "createdAt": "2026-07-28T12:00:00Z", "lastUpdatedAt": "2026-07-28T12:00:00Z",
                "ttlMs": null, "inputRequests": {"roots": {"method": "roots/list"}},
            });
            peer.send_async(
                &cx,
                &notification("notifications/tasks", 2, snapshot.clone()),
            )
            .await
            .unwrap();
            assert!(matches!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Task(_))
            ));
            assert!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );

            // The quiet watch must release the shared client so the input
            // operation required to produce its next event can be published.
            peer.send_async(&cx, &response(3, json!({"resultType": "complete"})))
                .await
                .unwrap();
            client
                .update_task_final_with_metadata(
                    &cx,
                    &token,
                    &serde_json::from_value(snapshot).unwrap(),
                    serde_json::from_value(json!({"roots": {"roots": []}})).unwrap(),
                    metadata,
                    &mut |_| {},
                )
                .await
                .unwrap();
            let update = receive(&cx, &mut peer, "tasks/update").await;
            assert_eq!(update.id, Some(RequestId::Number(3)));
            let parameters = update.params.unwrap();
            assert_eq!(parameters["taskId"], "task-a");
            assert_eq!(
                parameters["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                "task-listener-caller"
            );
            peer.send_async(&cx, &completed_task_event(2, 1))
                .await
                .unwrap();
            assert!(
                matches!(client.poll_subscription_event(&cx, &token, &mut owner).await.unwrap(), Some(MemorySubscriptionEvent::Task(event)) if matches!(event.params.task, crate::FinalTask::Completed { .. }))
            );
            peer.send_async(
                &cx,
                &response(
                    2,
                    json!({
                        "resultType": "complete", "_meta": {(SUBSCRIPTION_ID): 2},
                    }),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Terminal)
            ));
            assert!(
                client
                    .poll_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
            client.close(&cx).unwrap();
        });
    }

    #[test]
    fn memory_subscription_partial_ack_retains_inactive_filters_and_exact_completion() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let requested = SubscriptionFilter {
                tools_list_changed: Some(true),
                prompts_list_changed: Some(true),
                ..SubscriptionFilter::default()
            };
            let mut owner = client.subscribe(&cx, &token, requested).await.unwrap();
            receive(&cx, &mut peer, "subscriptions/listen").await;
            peer.send_async(
                &cx,
                &acknowledgement(
                    2,
                    json!({
                        "toolsListChanged": true, "promptsListChanged": false,
                        "resourcesListChanged": false, "resourceSubscriptions": [],
                    }),
                ),
            )
            .await
            .unwrap();
            let Some(MemorySubscriptionEvent::Acknowledged {
                accepted,
                unsupported,
            }) = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap()
            else {
                panic!("first subscription event is an acknowledgement");
            };
            assert_eq!(accepted.prompts_list_changed, Some(false));
            assert_eq!(accepted.resources_list_changed, Some(false));
            assert_eq!(accepted.resource_subscriptions, Some(Vec::new()));
            assert_eq!(unsupported.prompts_list_changed, Some(true));
            assert_eq!(unsupported.tools_list_changed, None);
            peer.send_async(
                &cx,
                &response(
                    2,
                    json!({
                        "resultType": "complete", "receipt": "private-receipt",
                        "_meta": {"io.modelcontextprotocol/subscriptionId": 2},
                    }),
                ),
            )
            .await
            .unwrap();
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Terminal)
            ));
            for rendered in [format!("{owner:?}"), format!("{owner:#?}")] {
                assert!(rendered.contains("request_id"));
                assert!(!rendered.contains("private-receipt"));
            }
            let result = owner.terminal_result().unwrap();
            let receipt = result
                .extras
                .members()
                .iter()
                .find(|member| member.name == "receipt")
                .expect("the owner retains the terminal receipt");
            assert_eq!(
                receipt.value,
                fastmcp_protocol::ExactJsonValue::String("private-receipt".to_owned())
            );
            assert!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_dropped_event_future_preserves_other_owners_ingress() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut first = open(&cx, &mut client, &mut peer, &token).await;
            let mut second = open(&cx, &mut client, &mut peer, &token).await;
            peer.send_async(&cx, &acknowledgement(3, json!({"toolsListChanged":true})))
                .await
                .unwrap();
            {
                let mut waiting = pin!(client.next_subscription_event(&cx, &token, &mut first));
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            assert_eq!(
                second.accepted_filter().unwrap().tools_list_changed,
                Some(true)
            );
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut second)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Acknowledged { .. })
            ));
            peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                .await
                .unwrap();
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut first)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Acknowledged { .. })
            ));
            assert!(!client.executor.has_external_controls(&cx).unwrap());
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_protocol_refusals_retire_only_the_named_owner() {
        run(|cx| async move {
            for invalid in [
                "widened_ack",
                "duplicate_ack",
                "event_before_ack",
                "wrong_cancel",
                "missing_cancel_id",
            ] {
                let (mut client, mut peer) = connected(&cx).await;
                let token = McpRequestCancellation::new();
                let mut rejected = open(&cx, &mut client, &mut peer, &token).await;
                let mut sibling = open(&cx, &mut client, &mut peer, &token).await;
                for owner in [&mut rejected, &mut sibling] {
                    if invalid == "event_before_ack" && owner.request_id() == &RequestId::Number(2)
                    {
                        continue;
                    }
                    if invalid == "widened_ack" && owner.request_id() == &RequestId::Number(2) {
                        continue;
                    }
                    let id = if owner.request_id() == &RequestId::Number(2) {
                        2
                    } else {
                        3
                    };
                    peer.send_async(&cx, &acknowledgement(id, json!({"toolsListChanged":true})))
                        .await
                        .unwrap();
                    client
                        .next_subscription_event(&cx, &token, owner)
                        .await
                        .unwrap();
                }
                let bad = match invalid {
                    "widened_ack" => acknowledgement(2, json!({"promptsListChanged":true})),
                    "duplicate_ack" => acknowledgement(2, json!({"toolsListChanged":true})),
                    "event_before_ack" => {
                        notification("notifications/tools/list_changed", 2, json!({}))
                    }
                    "wrong_cancel" => {
                        notification("notifications/cancelled", 2, json!({"requestId":3}))
                    }
                    _ => JsonRpcMessage::Request(JsonRpcRequest::notification(
                        "notifications/cancelled",
                        Some(json!({"requestId":2})),
                    )),
                };
                peer.send_async(&cx, &bad).await.unwrap();
                assert_eq!(
                    client
                        .next_subscription_event(&cx, &token, &mut rejected)
                        .await
                        .unwrap_err()
                        .code,
                    McpErrorCode::InvalidRequest,
                    "{invalid}"
                );
                client.drive_once(&cx, &token).await.unwrap();
                let cancelled = receive(&cx, &mut peer, "notifications/cancelled").await;
                assert_eq!(cancelled.params.as_ref().unwrap()["requestId"], 2);
                assert!(cancelled.params.as_ref().unwrap().get("_meta").is_none());
                assert_eq!(
                    client.final_result_cache_stats().invalidations,
                    0,
                    "{invalid}"
                );
                assert_eq!(client.subscriptions.catalog_generation("tools/list"), 0);
                peer.send_async(
                    &cx,
                    &notification("notifications/tools/list_changed", 3, json!({})),
                )
                .await
                .unwrap();
                assert!(matches!(
                    client
                        .next_subscription_event(&cx, &token, &mut sibling)
                        .await
                        .unwrap(),
                    Some(MemorySubscriptionEvent::Notification(_))
                ));
                ordinary_survives(&cx, &mut client, &mut peer).await;
            }
        });
    }

    #[test]
    fn memory_subscription_peer_teardown_has_no_fabricated_complete_result() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open(&cx, &mut client, &mut peer, &token).await;
            peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                .await
                .unwrap();
            client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap();
            peer.send_async(
                &cx,
                &notification("notifications/cancelled", 2, json!({"requestId":2})),
            )
            .await
            .unwrap();
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Terminal)
            ));
            assert!(owner.terminal_result().is_none());
            assert!(!client.executor.has_external_controls(&cx).unwrap());
            peer.send_async(&cx, &response(2, json!({
                "resultType":"complete", "_meta":{"io.modelcontextprotocol/subscriptionId":2},
            }))).await.unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            assert!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(owner.terminal_result().is_none());
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_queue_bounds_do_not_block_unrelated_requests() {
        run(|cx| async move {
            for oversized_event in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let token = McpRequestCancellation::new();
                let mut owner = open(&cx, &mut client, &mut peer, &token).await;
                peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                    .await
                    .unwrap();
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap();
                let count = if oversized_event {
                    1
                } else {
                    MAX_QUEUED_EVENTS + 1
                };
                for _ in 0..count {
                    let params = if oversized_event {
                        json!({"padding": "x".repeat(MAX_EVENT_SOURCE_BYTES)})
                    } else {
                        json!({})
                    };
                    peer.send_async(
                        &cx,
                        &notification("notifications/tools/list_changed", 2, params),
                    )
                    .await
                    .unwrap();
                    client.drive_once(&cx, &token).await.unwrap();
                }
                let changes = if oversized_event { 0 } else { count as u64 };
                assert_eq!(client.final_result_cache_stats().invalidations, changes);
                assert_eq!(
                    client.subscriptions.catalog_generation("tools/list"),
                    changes
                );
                let error = client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                assert_eq!(
                    error.message,
                    if oversized_event {
                        "Memory subscription event source byte bound exceeded"
                    } else {
                        "Memory subscription event queue is full"
                    }
                );
                assert_eq!(
                    client
                        .subscriptions
                        .queue_budget
                        .bytes
                        .load(Ordering::Acquire),
                    0
                );
                client.drive_once(&cx, &token).await.unwrap();
                receive(&cx, &mut peer, "notifications/cancelled").await;
                ordinary_survives(&cx, &mut client, &mut peer).await;
            }
        });
    }

    async fn cache_listener(
        cx: &Cx,
        client: &mut MemoryClient,
        peer: &mut MemoryTransport,
        token: &McpRequestCancellation,
        requested: SubscriptionFilter,
        accepted: Value,
    ) -> MemorySubscriptionExecution {
        let mut owner = client.subscribe(cx, token, requested).await.unwrap();
        let listen = receive(cx, peer, "subscriptions/listen").await;
        assert_eq!(listen.id, Some(RequestId::Number(2)));
        peer.send_async(cx, &acknowledgement(2, accepted))
            .await
            .unwrap();
        assert!(matches!(
            client
                .next_subscription_event(cx, token, &mut owner)
                .await
                .unwrap(),
            Some(MemorySubscriptionEvent::Acknowledged { .. })
        ));
        owner
    }

    fn tools_page(id: i64, name: &str) -> JsonRpcMessage {
        response(
            id,
            json!({
                "resultType":"complete", "ttlMs":60_000, "cacheScope":"private",
                "tools":[{"name":name,"inputSchema":{"type":"object"}}],
            }),
        )
    }

    fn tool_name(page: &CoreResult) -> String {
        let value: Value = serde_json::from_str(&page.encode().unwrap()).unwrap();
        value["tools"][0]["name"].as_str().unwrap().to_owned()
    }

    #[test]
    fn memory_catalog_overflow_invalidates_only_accepted_changes() {
        run(|cx| async move {
            for accepted in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let token = McpRequestCancellation::new();
                let mut owner = cache_listener(
                    &cx,
                    &mut client,
                    &mut peer,
                    &token,
                    tools_filter(),
                    json!({"toolsListChanged":accepted}),
                )
                .await;
                peer.send_async(&cx, &tools_page(3, "before")).await.unwrap();
                let page = client.list_tools(&cx, &token, None).await.unwrap();
                assert_eq!(tool_name(&page), "before");
                receive(&cx, &mut peer, "tools/list").await;

                let padding = client
                    .subscriptions
                    .queue_budget
                    .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES)
                    .unwrap();
                for id in [99, 2] {
                    assert_eq!(client.final_result_cache_stats().invalidations, 0);
                    peer.send_async(
                        &cx,
                        &notification("notifications/tools/list_changed", id, json!({})),
                    )
                    .await
                    .unwrap();
                    client.drive_once(&cx, &token).await.unwrap();
                }
                let error = owner.try_next_event(&cx, &token).unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                if accepted {
                    assert!(error.message.contains("byte bound exceeded"));
                } else {
                    assert!(error.message.contains("outside its accepted filter"));
                }
                let expected = u64::from(accepted);
                assert_eq!(client.final_result_cache_stats().invalidations, expected);
                assert_eq!(
                    client.subscriptions.catalog_generation("tools/list"),
                    expected
                );
                assert_eq!(client.subscriptions.catalog_generation("prompts/list"), 0);
                drop(padding);
                assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                client.flush_deferred_controls(&cx).await.unwrap();
                let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                assert_eq!(control.params.unwrap()["requestId"], 2);
                if accepted {
                    peer.send_async(&cx, &tools_page(4, "after")).await.unwrap();
                }
                let page = client.list_tools(&cx, &token, None).await.unwrap();
                assert_eq!(tool_name(&page), if accepted { "after" } else { "before" });
                assert_eq!(client.final_result_cache_stats().hits, u64::from(!accepted));
                if accepted {
                    let refresh = receive(&cx, &mut peer, "tools/list").await;
                    assert_eq!(refresh.id, Some(RequestId::Number(4)));
                }
                ordinary_survives(&cx, &mut client, &mut peer).await;
            }
        });
    }

    #[test]
    fn memory_overflow_fences_inflight_catalog_fill() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = cache_listener(
                &cx,
                &mut client,
                &mut peer,
                &token,
                tools_filter(),
                json!({"toolsListChanged":true}),
            )
            .await;
            let padding = client
                .subscriptions
                .queue_budget
                .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES)
                .unwrap();
            let mut serving = cx
                .spawn(move |peer_cx| async move {
                    let request = receive(&peer_cx, &mut peer, "tools/list").await;
                    assert_eq!(request.id, Some(RequestId::Number(3)));
                    peer.send_async(
                        &peer_cx,
                        &notification("notifications/tools/list_changed", 2, json!({})),
                    )
                    .await
                    .unwrap();
                    let control = receive(&peer_cx, &mut peer, "notifications/cancelled").await;
                    assert_eq!(control.params.unwrap()["requestId"], 2);
                    peer.send_async(&peer_cx, &tools_page(3, "racing"))
                        .await
                        .unwrap();
                    peer
                })
                .unwrap();
            let page = client.list_tools(&cx, &token, None).await.unwrap();
            assert_eq!(tool_name(&page), "racing");
            let mut peer = serving.join(&cx).await.unwrap();
            drop(padding);
            let error = owner.try_next_event(&cx, &token).unwrap_err();
            assert!(error.message.contains("byte bound exceeded"));
            assert_eq!(client.final_result_cache_stats().fills, 0);
            assert_eq!(client.final_result_cache_stats().invalidations, 1);
            peer.send_async(&cx, &tools_page(4, "current")).await.unwrap();
            for _ in 0..2 {
                let page = client.list_tools(&cx, &token, None).await.unwrap();
                assert_eq!(tool_name(&page), "current");
            }
            let refresh = receive(&cx, &mut peer, "tools/list").await;
            assert_eq!(refresh.id, Some(RequestId::Number(4)));
            assert_eq!(client.final_result_cache_stats().fills, 1);
            assert_eq!(client.final_result_cache_stats().hits, 1);
        });
    }

    #[test]
    fn memory_resource_overflow_keeps_unrelated_cached_reads() {
        run(|cx| async move {
            for uri in ["file:///one", "file:///two", "not an absolute URI"] {
                let (mut client, mut peer) = connected(&cx).await;
                let token = McpRequestCancellation::new();
                let mut owner = cache_listener(
                    &cx,
                    &mut client,
                    &mut peer,
                    &token,
                    SubscriptionFilter {
                        resource_subscriptions: Some(vec!["file:///one".to_owned()]),
                        ..SubscriptionFilter::default()
                    },
                    json!({"resourceSubscriptions":["file:///one"]}),
                )
                .await;
                let resource = |id| {
                    response(
                        id,
                        json!({
                            "resultType":"complete", "contents":[],
                            "ttlMs":60_000, "cacheScope":"private",
                        }),
                    )
                };
                for (id, key) in [(3, "file:///one"), (4, "file:///two")] {
                    peer.send_async(&cx, &resource(id)).await.unwrap();
                    client.read_resource(&cx, &token, key).await.unwrap();
                    let wire = receive(&cx, &mut peer, "resources/read").await;
                    assert_eq!(wire.params.unwrap()["uri"], key);
                }
                assert_eq!(client.final_result_cache_stats().fills, 2);
                let padding = client
                    .subscriptions
                    .queue_budget
                    .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES)
                    .unwrap();
                let update = notification("notifications/resources/updated", 2, json!({"uri":uri}));
                peer.send_async(&cx, &update).await.unwrap();
                client.drive_once(&cx, &token).await.unwrap();
                drop(padding);
                let matched = uri == "file:///one";
                let error = owner.try_next_event(&cx, &token).unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidRequest);
                let diagnostic = match uri {
                    "file:///one" => "byte bound exceeded",
                    "file:///two" => "outside its accepted filter",
                    _ => "invalid server notification",
                };
                assert!(error.message.contains(diagnostic), "{error}");
                client.flush_deferred_controls(&cx).await.unwrap();
                let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                assert_eq!(control.params.unwrap()["requestId"], 2);
                let stats = client.final_result_cache_stats();
                assert_eq!(stats.invalidations, u64::from(matched));
                assert_eq!(client.subscriptions.catalog_generation("resources/list"), 0);
                client
                    .read_resource(&cx, &token, "file:///two")
                    .await
                    .unwrap();
                assert_eq!(client.next_id, 5);
                if matched {
                    peer.send_async(&cx, &resource(5)).await.unwrap();
                }
                client
                    .read_resource(&cx, &token, "file:///one")
                    .await
                    .unwrap();
                if matched {
                    let wire = receive(&cx, &mut peer, "resources/read").await;
                    assert_eq!(wire.params.unwrap()["uri"], "file:///one");
                }
                let hits = client.final_result_cache_stats().hits;
                assert_eq!(hits, if matched { 1 } else { 2 });
            }
        });
    }

    #[test]
    fn memory_subscription_proxy_cleanup_keeps_buffered_event_charged() {
        run(|cx| async move {
            for cancel_waiter in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut owner = open(&cx, &mut client, &mut peer, &live).await;
                let ack = acknowledgement(2, json!({"toolsListChanged":true}));
                peer.send_async(&cx, &ack).await.unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                let charged = client.subscriptions.queued_event_bytes();
                assert!(charged > 0);

                // Leave the sibling's request in the only outbound slot.
                let sibling = client.subscribe(&cx, &live, tools_filter()).await.unwrap();
                drop(sibling);
                let waiter = McpRequestCancellation::new();
                let first = client.poll_subscription_event_for_proxy(&cx, &waiter, &mut owner);
                poll_pending(first).await;
                assert_eq!(client.subscriptions.queued_event_bytes(), charged);
                assert_eq!(lock(&owner.state).events.len(), 1);

                let retry = client.poll_subscription_event_for_proxy(&cx, &waiter, &mut owner);
                let mut retry = Box::pin(retry);
                poll_pending(retry.as_mut()).await;
                if cancel_waiter {
                    waiter.cancel();
                }
                let request = receive(&cx, &mut peer, "subscriptions/listen").await;
                assert_eq!(request.id, Some(RequestId::Number(3)));
                let event = retry.await;
                let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                assert_eq!(control.params.unwrap()["requestId"], 3);
                if cancel_waiter {
                    assert_eq!(event.unwrap_err().code, McpErrorCode::RequestCancelled);
                } else {
                    assert!(matches!(
                        event.unwrap(),
                        Some(MemorySubscriptionEvent::Acknowledged { accepted, .. })
                            if accepted == tools_filter()
                    ));
                }
                assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                assert!(owner.try_next_event(&cx, &live).unwrap().is_none());
                drop(owner);
                client.flush_deferred_controls(&cx).await.unwrap();
                let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                assert_eq!(control.params.unwrap()["requestId"], 2);
                ordinary_survives(&cx, &mut client, &mut peer).await;
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_subscription_failed_proxy_cleanup_keeps_elected_history() {
        run(|cx| async move {
            for queued in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut owner = open(&cx, &mut client, &mut peer, &live).await;
                let ack = acknowledgement(2, json!({"toolsListChanged":true}));
                peer.send_async(&cx, &ack).await.unwrap();
                let event = client.next_subscription_event(&cx, &live, &mut owner).await;
                assert!(matches!(
                    event.unwrap(),
                    Some(MemorySubscriptionEvent::Acknowledged { .. })
                ));
                let sibling = open(&cx, &mut client, &mut peer, &live).await;
                if queued {
                    let notice = notification("notifications/tools/list_changed", 2, json!({}));
                    peer.send_async(&cx, &notice).await.unwrap();
                    client.drive_once(&cx, &live).await.unwrap();
                }
                let end = response(
                    2,
                    json!({"resultType":"complete","_meta":{(SUBSCRIPTION_ID):2}}),
                );
                peer.send_async(&cx, &end).await.unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                let charged = client.subscriptions.queued_event_bytes();
                assert_eq!(charged > 0, queued);
                drop(sibling);
                drop(peer);
                assert!(
                    client
                        .poll_subscription_event_for_proxy(&cx, &live, &mut owner)
                        .await
                        .is_err()
                );
                assert!(client.is_closed());
                assert_eq!(client.subscriptions.queued_event_bytes(), charged);
                assert!(owner.terminal_result().is_none());
                if queued {
                    assert!(matches!(
                        owner.try_next_event(&cx, &live).unwrap(),
                        Some(MemorySubscriptionEvent::Notification(_))
                    ));
                }
                assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                assert!(matches!(
                    owner.try_next_event(&cx, &live).unwrap(),
                    Some(MemorySubscriptionEvent::Terminal)
                ));
                assert!(owner.terminal_result().is_some());
                assert!(owner.try_next_event(&cx, &live).unwrap().is_none());
            }
        });
    }

    #[test]
    fn memory_subscription_buffered_delivery_yields_without_releasing_the_next_event() {
        run(|cx| async move {
            for drive in [
                SubscriptionDrive::UntilEvent,
                SubscriptionDrive::SingleTurn,
                SubscriptionDrive::Proxy,
            ] {
                for cancel in [false, true] {
                    let (mut client, mut peer) = connected(&cx).await;
                    let live = McpRequestCancellation::new();
                    let mut owner = open(&cx, &mut client, &mut peer, &live).await;
                    let ack = acknowledgement(2, json!({"toolsListChanged":true}));
                    peer.send_async(&cx, &ack).await.unwrap();
                    let event = client.next_subscription_event(&cx, &live, &mut owner).await;
                    assert!(matches!(
                        event.unwrap(),
                        Some(MemorySubscriptionEvent::Acknowledged { .. })
                    ));
                    let notice = notification("notifications/tools/list_changed", 2, json!({}));
                    for _ in 0..80 {
                        peer.send_async(&cx, &notice).await.unwrap();
                        client.drive_once(&cx, &live).await.unwrap();
                    }
                    let before = client.subscriptions.queued_event_bytes();
                    assert!(before > 0);
                    let waiter = McpRequestCancellation::new();
                    let mut delivered = 0;
                    poll_pending(async {
                        while delivered < 80 {
                            let event = match drive {
                                SubscriptionDrive::UntilEvent => {
                                    client
                                        .next_subscription_event(&cx, &waiter, &mut owner)
                                        .await
                                }
                                SubscriptionDrive::SingleTurn => {
                                    client
                                        .poll_subscription_event(&cx, &waiter, &mut owner)
                                        .await
                                }
                                SubscriptionDrive::Proxy => {
                                    client
                                        .poll_subscription_event_for_proxy(&cx, &waiter, &mut owner)
                                        .await
                                }
                            };
                            assert!(matches!(
                                event.unwrap(),
                                Some(MemorySubscriptionEvent::Notification(_))
                            ));
                            delivered += 1;
                        }
                    })
                    .await;
                    assert!((1..=64).contains(&delivered));
                    let remaining = 80 - delivered;
                    assert_eq!(lock(&owner.state).events.len(), remaining);
                    let retained = client.subscriptions.queued_event_bytes();
                    assert_eq!(retained * 80, before * remaining);
                    if cancel {
                        waiter.cancel();
                        let event = client
                            .next_subscription_event(&cx, &waiter, &mut owner)
                            .await;
                        assert_eq!(event.unwrap_err().code, McpErrorCode::RequestCancelled);
                        client.flush_deferred_controls(&cx).await.unwrap();
                        let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                        assert_eq!(control.params.unwrap()["requestId"], 2);
                    } else {
                        for _ in 0..remaining {
                            assert!(matches!(
                                owner.try_next_event(&cx, &live).unwrap(),
                                Some(MemorySubscriptionEvent::Notification(_))
                            ));
                        }
                    }
                    assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                    assert!(owner.try_next_event(&cx, &live).unwrap().is_none());
                    ordinary_survives(&cx, &mut client, &mut peer).await;
                }
            }
        });
    }

    #[test]
    fn memory_subscription_full_data_queue_preserves_peer_teardown() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open(&cx, &mut client, &mut peer, &token).await;
            peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged": true})))
                .await
                .unwrap();
            client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap();
            for _ in 0..MAX_QUEUED_EVENTS {
                peer.send_async(
                    &cx,
                    &notification("notifications/tools/list_changed", 2, json!({})),
                )
                .await
                .unwrap();
                client.drive_once(&cx, &token).await.unwrap();
            }
            assert_eq!(lock(&owner.state).events.len(), MAX_QUEUED_EVENTS);
            peer.send_async(
                &cx,
                &notification("notifications/cancelled", 2, json!({"requestId": 2})),
            )
            .await
            .unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            for _ in 0..MAX_QUEUED_EVENTS {
                assert!(matches!(
                    client
                        .next_subscription_event(&cx, &token, &mut owner)
                        .await
                        .unwrap(),
                    Some(MemorySubscriptionEvent::Notification(_))
                ));
            }
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Terminal)
            ));
            assert!(owner.terminal_result().is_none());
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                0
            );
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_owner_limit_releases_dropped_handles() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owners = Vec::new();
            for _ in 0..MAX_SUBSCRIPTIONS {
                owners.push(open(&cx, &mut client, &mut peer, &token).await);
            }
            let next_id = client.next_id;
            assert_eq!(
                client
                    .subscribe(&cx, &token, tools_filter())
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidParams
            );
            assert_eq!(client.next_id, next_id);
            drop(owners.remove(0));
            client.drive_once(&cx, &token).await.unwrap();
            let cancelled = receive(&cx, &mut peer, "notifications/cancelled").await;
            assert_eq!(cancelled.params.unwrap()["requestId"], 2);
            let replacement = open(&cx, &mut client, &mut peer, &token).await;
            assert_eq!(replacement.request_id(), &RequestId::Number(next_id));
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_uses_one_receipt_for_expiry_and_renewal() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open(&cx, &mut client, &mut peer, &token).await;
            let initial = client.executor.pending_records().remove(0);
            let idle = SubscriptionTimeoutPolicy::default().idle_timeout();
            let start = initial.idle_deadline - idle;
            let mut expected = initial.idle_deadline;
            let changed = |id| notification("notifications/tools/list_changed", id, json!({}));
            for (offset, owned, event) in [
                (
                    1,
                    true,
                    acknowledgement(2, json!({"toolsListChanged":true})),
                ),
                (2, false, changed(3)),
                (3, true, changed(2)),
            ] {
                peer.send_async(&cx, &event).await.unwrap();
                let (frame, _) = client.receiver.recv_with_source_async(&cx).await.unwrap();
                let received_at = start + Duration::from_secs(offset);
                admit_frame(
                    &client.executor,
                    &mut client.subscriptions,
                    &cx,
                    (frame, received_at),
                )
                .unwrap();
                if owned {
                    expected = received_at + idle;
                }
                let record = client.executor.pending_records().remove(0);
                assert_eq!(record.idle_deadline, expected);
                assert_eq!(record.absolute_deadline, initial.absolute_deadline);
            }
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Acknowledged { .. })
            ));
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Notification(_))
            ));
            assert_eq!(client.executor.pending_records()[0].idle_deadline, expected);
        });
    }

    #[test]
    fn memory_subscription_proxy_waiter_preserves_expired_owner_timeout() {
        run(|cx| async move {
            let short = Duration::from_millis(1);
            let long = Duration::from_secs(60);
            for (idle, absolute, source) in [(short, long, "idle"), (long, short, "absolute")] {
                for stop_waiter in [false, true] {
                    let (mut client, mut peer) = connected(&cx).await;
                    let origin = McpRequestCancellation::new();
                    let waiter = McpRequestCancellation::new();
                    let policy = SubscriptionTimeoutPolicy::new(idle, absolute).unwrap();
                    let mut owner = client
                        .subscribe_with_timeout_policy(&cx, &origin, tools_filter(), policy)
                        .await
                        .unwrap();
                    let request = receive(&cx, &mut peer, "subscriptions/listen").await;
                    assert_eq!(request.id.as_ref(), Some(owner.request_id()));
                    // Cross the actual committed deadline without running a
                    // driver turn that would preselect the timeout for us.
                    let deadline = client.executor.next_pending_deadline().unwrap();
                    while let Some(delay) = deadline.checked_duration_since(Instant::now()) {
                        asupersync::time::sleep(cx.now(), delay).await;
                    }
                    if stop_waiter {
                        waiter.cancel();
                    }
                    let error = client
                        .poll_subscription_event_for_proxy(&cx, &waiter, &mut owner)
                        .await
                        .unwrap_err();
                    assert_eq!(error.code, McpErrorCode::RequestCancelled);
                    assert_eq!(error.data.unwrap()["timeoutSource"], source);
                    assert!(!origin.is_cancel_requested());
                    let control = receive(&cx, &mut peer, "notifications/cancelled").await;
                    assert_eq!(control.params.unwrap()["requestId"], 2);
                    assert!(owner.try_next_event(&cx, &origin).unwrap().is_none());
                    ordinary_survives(&cx, &mut client, &mut peer).await;
                }
            }
        });
    }

    #[test]
    fn memory_subscription_cancellation_and_timeouts_beat_buffered_events() {
        run(|cx| async move {
            for cause in [
                "idle",
                "absolute",
                "origin",
                "waiter-token",
                "waiter-caller",
                "waiter-deadline",
            ] {
                let (mut client, mut peer) = connected(&cx).await;
                let origin = McpRequestCancellation::new();
                let live = McpRequestCancellation::new();
                let observer = McpRequestCancellation::new();
                let policy =
                    SubscriptionTimeoutPolicy::new(Duration::from_secs(2), Duration::from_secs(6))
                        .unwrap();
                let mut owner = client
                    .subscribe_with_timeout_policy(&cx, &origin, tools_filter(), policy)
                    .await
                    .unwrap();
                receive(&cx, &mut peer, "subscriptions/listen").await;
                peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                    .await
                    .unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                let record = client
                    .executor
                    .pending_records()
                    .into_iter()
                    .find(|record| record.request_id == RequestId::Number(2))
                    .unwrap();
                match cause {
                    "idle" => client
                        .executor
                        .poll_timeouts_at(&cx, record.idle_deadline)
                        .unwrap(),
                    "absolute" => client
                        .executor
                        .poll_timeouts_at(&cx, record.absolute_deadline)
                        .unwrap(),
                    "origin" => assert!(
                        origin.cancel(),
                        "the origin token must still be live for this arm to be the cause"
                    ),
                    "waiter-token" => assert!(observer.cancel()),
                    "waiter-caller" | "waiter-deadline" => {}
                    _ => unreachable!(),
                }
                let waiter = match cause {
                    "waiter-caller" => {
                        let stopped = Cx::for_testing();
                        stopped.set_cancel_requested(true);
                        stopped
                    }
                    "waiter-deadline" => Cx::for_testing_with_budget(
                        asupersync::Budget::new().with_deadline(asupersync::Time::ZERO),
                    ),
                    _ => cx.clone(),
                };
                let error = client
                    .next_subscription_event(&waiter, &observer, &mut owner)
                    .await
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                if matches!(cause, "idle" | "absolute") {
                    assert_eq!(error.data.as_ref().unwrap()["timeoutSource"], cause);
                }
                assert_eq!(origin.is_cancel_requested(), cause == "origin");
                assert!(owner.terminal_result().is_none());
                assert!(
                    client
                        .next_subscription_event(&waiter, &observer, &mut owner)
                        .await
                        .unwrap()
                        .is_none()
                );
                client.drive_once(&cx, &live).await.unwrap();
                receive(&cx, &mut peer, "notifications/cancelled").await;
                ordinary_survives(&cx, &mut client, &mut peer).await;
            }
        });
    }

    #[test]
    fn memory_subscription_current_waiter_cancellation_preserves_elected_completion() {
        run(|cx| async move {
            for cause in ["live", "token", "caller", "deadline"] {
                let (mut client, mut peer) = connected(&cx).await;
                let original = McpRequestCancellation::new();
                let live = McpRequestCancellation::new();
                let observer = McpRequestCancellation::new();
                let mut owner = open(&cx, &mut client, &mut peer, &original).await;
                peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                    .await
                    .unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                peer.send_async(
                    &cx,
                    &response(
                        2,
                        json!({
                            "resultType":"complete",
                            "_meta":{"io.modelcontextprotocol/subscriptionId":2},
                        }),
                    ),
                )
                .await
                .unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                let waiter = match cause {
                    "caller" => {
                        let stopped = Cx::for_testing();
                        stopped.set_cancel_requested(true);
                        stopped
                    }
                    "deadline" => Cx::for_testing_with_budget(
                        asupersync::Budget::new().with_deadline(asupersync::Time::ZERO),
                    ),
                    _ => cx.clone(),
                };
                if cause == "token" {
                    assert!(observer.cancel());
                }
                assert!(matches!(
                    client
                        .next_subscription_event(&waiter, &observer, &mut owner)
                        .await
                        .unwrap(),
                    Some(MemorySubscriptionEvent::Acknowledged { .. })
                ));
                assert!(matches!(
                    client
                        .next_subscription_event(&waiter, &observer, &mut owner)
                        .await
                        .unwrap(),
                    Some(MemorySubscriptionEvent::Terminal)
                ));
                assert!(owner.terminal_result().is_some());
                assert!(
                    client
                        .next_subscription_event(&waiter, &observer, &mut owner)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(client.take_cancellation_events().is_empty());
                assert!(!original.is_cancel_requested());
                assert!(cx.checkpoint().is_ok());
                ordinary_survives(&cx, &mut client, &mut peer).await;
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_subscription_close_preserves_elected_terminal_queues_after_registry_pruning() {
        run(|cx| async move {
            for peer_teardown in [false, true] {
                for prune in [false, true] {
                    let (mut client, mut peer) = connected(&cx).await;
                    let token = McpRequestCancellation::new();
                    let mut owner = open(&cx, &mut client, &mut peer, &token).await;
                    peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged": true})))
                        .await
                        .unwrap();
                    client
                        .next_subscription_event(&cx, &token, &mut owner)
                        .await
                        .unwrap();
                    peer.send_async(
                        &cx,
                        &notification("notifications/tools/list_changed", 2, json!({})),
                    )
                    .await
                    .unwrap();
                    client.drive_once(&cx, &token).await.unwrap();
                    let terminal = if peer_teardown {
                        notification("notifications/cancelled", 2, json!({"requestId": 2}))
                    } else {
                        response(
                            2,
                            json!({
                                "resultType": "complete",
                                "_meta": {"io.modelcontextprotocol/subscriptionId": 2},
                            }),
                        )
                    };
                    peer.send_async(&cx, &terminal).await.unwrap();
                    client.drive_once(&cx, &token).await.unwrap();
                    let sibling = if prune {
                        Some(open(&cx, &mut client, &mut peer, &token).await)
                    } else {
                        None
                    };
                    let key = owner.request_id().correlation_key().unwrap();
                    assert_eq!(client.subscriptions.owners.contains_key(&key), !prune);
                    let budget = Arc::clone(&client.subscriptions.queue_budget);
                    let retained = budget.bytes.load(Ordering::Acquire);
                    assert!(retained > 0);
                    client.close(&cx).unwrap();
                    assert_eq!(
                        budget.bytes.load(Ordering::Acquire),
                        retained,
                        "close cannot erase already elected terminal history based on registry pruning"
                    );
                    assert!(matches!(
                        client
                            .next_subscription_event(&cx, &token, &mut owner)
                            .await
                            .unwrap(),
                        Some(MemorySubscriptionEvent::Notification(_))
                    ));
                    assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
                    assert!(matches!(
                        client
                            .next_subscription_event(&cx, &token, &mut owner)
                            .await
                            .unwrap(),
                        Some(MemorySubscriptionEvent::Terminal)
                    ));
                    assert_eq!(owner.terminal_result().is_some(), !peer_teardown);
                    assert!(
                        client
                            .next_subscription_event(&cx, &token, &mut owner)
                            .await
                            .unwrap()
                            .is_none()
                    );
                    drop(sibling);
                }
            }
        });
    }

    async fn retire_queued_listener(
        cx: &Cx,
        client: &mut MemoryClient,
        peer: &mut MemoryTransport,
        token: &McpRequestCancellation,
        peer_teardown: bool,
    ) -> (MemorySubscriptionExecution, MemorySubscriptionExecution) {
        let owner = open(cx, client, peer, token).await;
        let ack = acknowledgement(2, json!({"toolsListChanged": true}));
        peer.send_async(cx, &ack).await.unwrap();
        client.drive_once(cx, token).await.unwrap();
        let terminal = if peer_teardown {
            notification("notifications/cancelled", 2, json!({"requestId": 2}))
        } else {
            response(
                2,
                json!({
                    "resultType": "complete",
                    "_meta": {"io.modelcontextprotocol/subscriptionId": 2},
                }),
            )
        };
        peer.send_async(cx, &terminal).await.unwrap();
        client.drive_once(cx, token).await.unwrap();
        let sibling = open(cx, client, peer, token).await;
        let key = owner.request_id().correlation_key().unwrap();
        assert!(!client.subscriptions.owners.contains_key(&key));
        assert_eq!(client.subscriptions.retired_queues.len(), 1);
        assert_eq!(
            client.subscriptions.queued_event_bytes(),
            serde_json::to_vec(&ack).unwrap().len()
        );
        (owner, sibling)
    }

    #[test]
    fn memory_retired_queues_reclaim_unavailable_receipts_before_admission() {
        run(|cx| async move {
            for peer_teardown in [false, true] {
                for at_deadline in [false, true] {
                    let (mut client, mut peer) = connected(&cx).await;
                    let token = McpRequestCancellation::new();
                    let (mut owner, _sibling) =
                        retire_queued_listener(&cx, &mut client, &mut peer, &token, peer_teardown)
                            .await;
                    let retained = client.subscriptions.queued_event_bytes();
                    let expiry = lock(&owner.state)
                        .inner
                        .subscription_queue_deadline()
                        .unwrap();
                    client
                        .subscriptions
                        .discard_expired_queues(expiry - Duration::from_nanos(1));
                    assert_eq!(client.subscriptions.queued_event_bytes(), retained);
                    // Remove the exact receipt without sleeping through its TTL.
                    let outcome = client
                        .executor
                        .try_take_response(&mut lock(&owner.state).inner);
                    if peer_teardown {
                        assert_eq!(outcome.unwrap_err().code, McpErrorCode::RequestCancelled);
                    } else {
                        assert_eq!(outcome.unwrap().unwrap().id, Some(RequestId::Number(2)));
                    }
                    if !at_deadline {
                        let third = open(&cx, &mut client, &mut peer, &token).await;
                        assert_eq!(third.request_id(), &RequestId::Number(4));
                        assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                        ordinary_survives(&cx, &mut client, &mut peer).await;
                    } else if peer_teardown {
                        // Age the registration too. An ordinary request must
                        // run cleanup even with no new listener or pressure.
                        let queues = &mut client.subscriptions.retired_queues;
                        let ((deadline, generation), weak) = queues.pop_first().unwrap();
                        assert_eq!(deadline, expiry);
                        assert_eq!(generation, lock(&owner.state).inner.generation());
                        queues.insert((Instant::now(), generation), weak);
                        ordinary_survives(&cx, &mut client, &mut peer).await;
                    } else {
                        client.subscriptions.discard_expired_queues(expiry);
                    }
                    assert!(client.subscriptions.retired_queues.is_empty());
                    assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                    assert!(lock(&owner.state).events.is_empty());
                    assert_eq!(
                        owner.try_next_event(&cx, &token).unwrap_err().code,
                        McpErrorCode::InvalidRequest
                    );
                    assert!(owner.try_next_event(&cx, &token).unwrap().is_none());
                }
            }
        });
    }

    #[test]
    fn memory_retired_queues_release_pressure_without_stealing_elected_events() {
        run(|cx| async move {
            for consumed in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let token = McpRequestCancellation::new();
                let (mut owner, mut sibling) =
                    retire_queued_listener(&cx, &mut client, &mut peer, &token, false).await;
                let retained = client.subscriptions.queued_event_bytes();
                let next = acknowledgement(3, json!({"toolsListChanged": true}));
                assert_eq!(serde_json::to_vec(&next).unwrap().len(), retained);
                // One equal-sized frame fits exactly if the first charge is released.
                let padding = client
                    .subscriptions
                    .queue_budget
                    .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES - retained)
                    .unwrap();
                if consumed {
                    let reply = client
                        .executor
                        .try_take_response(&mut lock(&owner.state).inner)
                        .unwrap()
                        .unwrap();
                    assert_eq!(reply.id, Some(RequestId::Number(2)));
                }
                peer.send_async(&cx, &next).await.unwrap();
                client.drive_once(&cx, &token).await.unwrap();
                assert_eq!(
                    client.subscriptions.queued_event_bytes(),
                    MAX_CONNECTION_QUEUED_EVENT_BYTES
                );
                if consumed {
                    assert!(lock(&owner.state).events.is_empty());
                    assert!(matches!(
                        sibling.try_next_event(&cx, &token).unwrap(),
                        Some(MemorySubscriptionEvent::Acknowledged { .. })
                    ));
                    assert!(!client.executor.has_external_controls(&cx).unwrap());
                } else {
                    let error = sibling.try_next_event(&cx, &token).unwrap_err();
                    assert_eq!(
                        error.message,
                        "Memory connection subscription event byte bound exceeded"
                    );
                    assert!(matches!(
                        owner.try_next_event(&cx, &token).unwrap(),
                        Some(MemorySubscriptionEvent::Acknowledged { .. })
                    ));
                    assert!(matches!(
                        owner.try_next_event(&cx, &token).unwrap(),
                        Some(MemorySubscriptionEvent::Terminal)
                    ));
                    assert!(owner.terminal_result().is_some());
                    assert!(owner.try_next_event(&cx, &token).unwrap().is_none());
                    client.drive_once(&cx, &token).await.unwrap();
                    let cancelled = receive(&cx, &mut peer, "notifications/cancelled").await;
                    assert_eq!(cancelled.params.unwrap()["requestId"], 3);
                }
                drop(padding);
                assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                ordinary_survives(&cx, &mut client, &mut peer).await;
            }
        });
    }

    #[test]
    fn memory_retired_queues_preserve_active_capacity_and_drop_ownership() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let (owner, sibling) =
                retire_queued_listener(&cx, &mut client, &mut peer, &token, true).await;
            let retained = client.subscriptions.queued_event_bytes();
            let mut active = vec![sibling];
            for _ in 1..MAX_SUBSCRIPTIONS {
                active.push(open(&cx, &mut client, &mut peer, &token).await);
            }
            let next_id = client.next_id;
            assert_eq!(
                client
                    .subscribe(&cx, &token, tools_filter())
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidParams
            );
            assert_eq!(client.next_id, next_id);
            peer.send_async(
                &cx,
                &notification("notifications/tools/list_changed", 2, json!({})),
            )
            .await
            .unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            assert_eq!(client.subscriptions.queued_event_bytes(), retained);
            let weak = Arc::downgrade(&owner.state);
            drop(owner);
            assert!(weak.upgrade().is_none());
            assert_eq!(client.subscriptions.queued_event_bytes(), 0);
            client.poll_timeouts(&cx).unwrap();
            assert!(client.subscriptions.retired_queues.is_empty());
            assert!(!client.executor.has_external_controls(&cx).unwrap());
            assert_eq!(client.executor.pending_records().len(), active.len());
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_reclaims_queue_when_terminal_receipt_is_unavailable() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open(&cx, &mut client, &mut peer, &token).await;
            peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged": true})))
                .await
                .unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            peer.send_async(&cx, &response(2, json!({
                "resultType": "complete", "_meta": {"io.modelcontextprotocol/subscriptionId": 2},
            }))).await.unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            let budget = Arc::clone(&client.subscriptions.queue_budget);
            assert!(budget.bytes.load(Ordering::Acquire) > 0);
            {
                let mut state = lock(&owner.state);
                // Consume the lower-level receipt to exercise the same absent
                // pending/terminal state left by bounded terminal retention,
                // without sleeping through the executor's retention period.
                assert!(
                    client
                        .executor
                        .try_take_response(&mut state.inner)
                        .unwrap()
                        .is_some()
                );
                assert!(!state.inner.is_pending_subscription());
                assert!(state.inner.terminal_reason().is_none());
            }
            client.subscriptions.ensure_capacity().unwrap();
            assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
            assert!(lock(&owner.state).events.is_empty());
            assert_eq!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[test]
    fn memory_subscription_terminal_frame_releases_queues_in_the_same_turn() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let live = McpRequestCancellation::new();
            let mut owner = open(&cx, &mut client, &mut peer, &live).await;
            peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                .await
                .unwrap();
            client.drive_once(&cx, &live).await.unwrap();
            let retained = client.subscriptions.queued_event_bytes();
            assert!(retained > 0);

            // An unknown ID is diagnostic only. Omitting the same ID makes
            // this a connection failure even though the codec accepts both.
            let mut reply = JsonRpcResponse::error(
                Some(RequestId::Number(99)),
                McpError::invalid_request("request refused").into(),
            );
            peer.send_async(&cx, &JsonRpcMessage::Response(reply.clone()))
                .await
                .unwrap();
            client.drive_once(&cx, &live).await.unwrap();
            assert!(!client.is_closed());
            assert_eq!(client.subscriptions.queued_event_bytes(), retained);
            let diagnostic = reply.clone();
            reply.id = None;
            peer.send_async(&cx, &JsonRpcMessage::Response(reply))
                .await
                .unwrap();
            let error = client.drive_once(&cx, &live).await.unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert_eq!(error.message, "Peer response omitted a request ID");
            assert!(client.is_closed());
            assert_eq!(client.subscriptions.queued_event_bytes(), 0);
            assert_eq!(client.take_uncorrelated_responses(), [diagnostic]);
            let failure = client
                .next_subscription_event(&cx, &live, &mut owner)
                .await
                .unwrap_err();
            assert_eq!(failure.message, error.message);
            assert!(
                client
                    .next_subscription_event(&cx, &live, &mut owner)
                    .await
                    .unwrap()
                    .is_none()
            );
        });
    }

    #[test]
    fn memory_subscription_control_overflow_releases_failed_siblings() {
        run(|cx| async move {
            for detached in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let live = McpRequestCancellation::new();
                let mut owner = open(&cx, &mut client, &mut peer, &live).await;
                peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                    .await
                    .unwrap();
                client.drive_once(&cx, &live).await.unwrap();
                // Leave the application request in the only outbound slot.
                // Each peer request must now queue a rejection.
                let mut request = client
                    .execute_core(&cx, &live, "tools/list", json!({}))
                    .await
                    .unwrap();
                let reverse = JsonRpcMessage::Request(JsonRpcRequest::new(
                    "roots/list",
                    Some(json!({})),
                    99,
                ));
                for _ in 0..crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS {
                    peer.send_async(&cx, &reverse).await.unwrap();
                    client.drive_once(&cx, &live).await.unwrap();
                }
                assert!(client.subscriptions.queued_event_bytes() > 0);
                assert!(!client.is_closed());
                let error = if detached {
                    drop(request);
                    assert!(client.is_closed());
                    client.list_tools(&cx, &live, None).await.unwrap_err()
                } else {
                    client.cancel(&cx, &mut request).unwrap_err()
                };
                assert_eq!(error.message, "Client cancellation control queue is full");
                assert_eq!(client.subscriptions.queued_event_bytes(), 0);
                // Check before another client turn can mask a missed release.
                // The peer can still drain the earlier request exactly once.
                assert!(matches!(
                    peer.send_async(&cx, &reverse).await,
                    Err(TransportError::Closed)
                ));
                let sent = receive(&cx, &mut peer, "tools/list").await;
                assert_eq!(sent.id, Some(RequestId::Number(3)));
                assert!(matches!(
                    peer.recv_async(&cx).await,
                    Err(TransportError::Closed)
                ));
                let failure = client
                    .next_subscription_event(&cx, &live, &mut owner)
                    .await
                    .unwrap_err();
                assert_eq!(failure.message, error.message);
                assert!(!live.is_cancel_requested());
            }
        });
    }

    #[test]
    fn memory_subscription_waiter_cancellation_survives_control_saturation() {
        run(|cx| async move {
            for buffered in [false, true] {
                let (mut client, mut peer) = connected(&cx).await;
                let original = McpRequestCancellation::new();
                let live = McpRequestCancellation::new();
                let observer = McpRequestCancellation::new();
                // Leave the real outgoing request queued, filling its one slot.
                let mut owner = client
                    .subscribe(&cx, &original, tools_filter())
                    .await
                    .unwrap();
                if buffered {
                    peer.send_async(&cx, &acknowledgement(2, json!({"toolsListChanged":true})))
                        .await
                        .unwrap();
                    client.drive_once(&cx, &live).await.unwrap();
                }
                let rejected = serde_json::to_vec(&JsonRpcMessage::Request(JsonRpcRequest::new(
                    "roots/list",
                    Some(json!({})),
                    2,
                )))
                .unwrap();
                for _ in 0..crate::execution::DEFAULT_MAX_IN_FLIGHT_EXECUTIONS {
                    client
                        .executor
                        .drive_frame(
                            &cx,
                            ReceivedTransportFrame::admit(rejected.clone()).unwrap(),
                        )
                        .unwrap();
                }
                assert!(client.executor.terminal_error().is_none());
                let error = if buffered {
                    assert!(observer.cancel());
                    client
                        .next_subscription_event(&cx, &observer, &mut owner)
                        .await
                        .unwrap_err()
                } else {
                    let mut waiting =
                        pin!(client.next_subscription_event(&cx, &observer, &mut owner));
                    poll_fn(|task| {
                        assert!(waiting.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    assert!(observer.cancel());
                    waiting.await.unwrap_err()
                };
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert!(client.executor.terminal_error().is_some());
                assert!(client.executor.pending_records().is_empty());
                assert!(!client.executor.has_external_controls(&cx).unwrap());
                assert!(owner.terminal_result().is_none());
                assert!(
                    client
                        .next_subscription_event(&cx, &observer, &mut owner)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(client.take_cancellation_events().len(), 1);
                assert!(!original.is_cancel_requested());
                assert!(cx.checkpoint().is_ok());
                client.close(&cx).unwrap();
            }
        });
    }

    #[test]
    fn memory_subscription_unnegotiated_tasks_filter_has_no_publication_or_id_cost() {
        run(|cx| async move {
            let (mut client, mut peer) = connected(&cx).await;
            let token = McpRequestCancellation::new();
            let filter =
                serde_json::from_value::<SubscriptionFilter>(json!({"taskIds":["task-a"]}))
                    .unwrap();
            assert_eq!(
                client
                    .subscribe(&cx, &token, filter)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidParams
            );
            assert_eq!(client.next_id, 2);
            assert!(client.executor.pending_records().is_empty());
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_subscription_large_task_events_and_source_limit_are_independent_of_controls() {
        run(|cx| async move {
            let (mut client, mut peer) = connected_tasks(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open_task(&cx, &mut client, &mut peer, &token).await;
            let message = completed_task_event(2, 6 * 1024 * 1024);
            let bytes = serde_json::to_vec(&message).unwrap().len();
            assert!(bytes > 256 * 1024 && bytes < MAX_EVENT_SOURCE_BYTES);
            peer.send_async(&cx, &message).await.unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                bytes
            );
            let Some(MemorySubscriptionEvent::Task(notification)) = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap()
            else {
                panic!("a legal large completed Task must be delivered");
            };
            let crate::FinalTask::Completed { result, .. } = &notification.params.task else {
                panic!("the admitted event must retain its completed result");
            };
            assert!(matches!(result.result.content.as_slice(),
                [fastmcp_protocol::common_types::ContentBlock::Text { text, .. }] if text.len() == 6 * 1024 * 1024));
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                0
            );
            drop(notification);

            let oversized = completed_task_event(2, MAX_EVENT_SOURCE_BYTES);
            peer.send_async(&cx, &oversized).await.unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            let error = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            assert_eq!(
                error.message,
                "Memory subscription event source byte bound exceeded"
            );
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                0
            );
            client.drive_once(&cx, &token).await.unwrap();
            receive(&cx, &mut peer, "notifications/cancelled").await;
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_subscription_large_task_queue_overflow_retires_only_its_owner() {
        run(|cx| async move {
            let (mut client, mut peer) = connected_tasks(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open_task(&cx, &mut client, &mut peer, &token).await;
            let mut sibling = open_task(&cx, &mut client, &mut peer, &token).await;
            let event = completed_task_event(2, 4 * 1024 * 1024);
            let bytes = serde_json::to_vec(&event).unwrap().len();
            assert!(2 * bytes <= MAX_QUEUED_EVENT_BYTES && 3 * bytes > MAX_QUEUED_EVENT_BYTES);
            for _ in 0..2 {
                peer.send_async(&cx, &event).await.unwrap();
                client.drive_once(&cx, &token).await.unwrap();
            }
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                2 * bytes
            );
            peer.send_async(&cx, &event).await.unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                0,
                "overflow must discard this owner's buffered data before its next read"
            );
            let error = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap_err();
            assert_eq!(error.message, "Memory subscription event queue is full");
            client.drive_once(&cx, &token).await.unwrap();
            receive(&cx, &mut peer, "notifications/cancelled").await;
            peer.send_async(&cx, &completed_task_event(3, 1024 * 1024))
                .await
                .unwrap();
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut sibling)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Task(_))
            ));
            assert_eq!(
                client
                    .subscriptions
                    .queue_budget
                    .bytes
                    .load(Ordering::Acquire),
                0
            );
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_subscription_aggregate_pressure_preserves_an_admitted_sibling() {
        run(|cx| async move {
            let (mut client, mut peer) = connected_tasks(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open_task(&cx, &mut client, &mut peer, &token).await;
            let mut sibling = open_task(&cx, &mut client, &mut peer, &token).await;
            let event = completed_task_event(2, 1024 * 1024);
            let bytes = serde_json::to_vec(&event).unwrap().len();
            let budget = Arc::clone(&client.subscriptions.queue_budget);
            // Hold a real shared-budget lease to exercise its exact boundary
            // without allocating 64 MiB of unrelated payloads in this test.
            // Both listener events still take the ordinary transport path.
            let retained = budget
                .reserve(MAX_CONNECTION_QUEUED_EVENT_BYTES - bytes)
                .unwrap();
            peer.send_async(&cx, &event).await.unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            assert_eq!(
                budget.bytes.load(Ordering::Acquire),
                MAX_CONNECTION_QUEUED_EVENT_BYTES
            );
            peer.send_async(&cx, &completed_task_event(3, 1024 * 1024))
                .await
                .unwrap();
            client.drive_once(&cx, &token).await.unwrap();
            let error = client
                .next_subscription_event(&cx, &token, &mut sibling)
                .await
                .unwrap_err();
            assert_eq!(
                error.message,
                "Memory connection subscription event byte bound exceeded"
            );
            assert_eq!(
                budget.bytes.load(Ordering::Acquire),
                MAX_CONNECTION_QUEUED_EVENT_BYTES
            );
            assert!(matches!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap(),
                Some(MemorySubscriptionEvent::Task(_))
            ));
            assert_eq!(
                budget.bytes.load(Ordering::Acquire),
                MAX_CONNECTION_QUEUED_EVENT_BYTES - bytes
            );
            drop(retained);
            assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
            client.drive_once(&cx, &token).await.unwrap();
            receive(&cx, &mut peer, "notifications/cancelled").await;
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_subscription_large_task_queue_releases_on_cancel_drop_and_close() {
        run(|cx| async move {
            for cause in [
                "cancel",
                "drop-owner",
                "close",
                "drop-client",
                "disconnect",
                "invalid-event",
            ] {
                let (mut client, mut peer) = connected_tasks(&cx).await;
                let token = McpRequestCancellation::new();
                let mut owner = open_task(&cx, &mut client, &mut peer, &token).await;
                let budget = Arc::clone(&client.subscriptions.queue_budget);
                peer.send_async(&cx, &completed_task_event(2, 1024 * 1024))
                    .await
                    .unwrap();
                client.drive_once(&cx, &token).await.unwrap();
                assert!(budget.bytes.load(Ordering::Acquire) > 1024 * 1024);
                match cause {
                    "cancel" => {
                        client.cancel_subscription(&cx, &mut owner).unwrap();
                        assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
                        assert_eq!(
                            client
                                .next_subscription_event(&cx, &token, &mut owner)
                                .await
                                .unwrap_err()
                                .code,
                            McpErrorCode::RequestCancelled
                        );
                    }
                    "drop-owner" => drop(owner),
                    "close" => {
                        client.close(&cx).unwrap();
                        assert!(
                            owner.accepted_filter().is_some(),
                            "the caller still retains its handle"
                        );
                    }
                    "drop-client" => {
                        drop(client);
                        assert!(
                            owner.accepted_filter().is_some(),
                            "the caller still retains its handle"
                        );
                        assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
                        continue;
                    }
                    "disconnect" => {
                        peer.close(&cx).unwrap();
                        assert!(client.drive_once(&cx, &token).await.is_err());
                        assert_eq!(
                            budget.bytes.load(Ordering::Acquire),
                            0,
                            "connection loss must release data before polling the failed owner"
                        );
                    }
                    "invalid-event" => {
                        peer.send_async(&cx, &acknowledgement(2, json!({"taskIds": ["task-a"]})))
                            .await
                            .unwrap();
                        client.drive_once(&cx, &token).await.unwrap();
                        assert_eq!(
                            budget.bytes.load(Ordering::Acquire),
                            0,
                            "rejected decode/admission must return both its temporary charge and retained data"
                        );
                        assert_eq!(
                            client
                                .next_subscription_event(&cx, &token, &mut owner)
                                .await
                                .unwrap_err()
                                .code,
                            McpErrorCode::InvalidRequest
                        );
                    }
                    _ => unreachable!(),
                }
                assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
                client.close(&cx).unwrap();
            }
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_task_subscription_retains_inert_metadata_and_checks_filter() {
        run(|cx| async move {
            let (mut client, mut peer) = connected_tasks(&cx).await;
            let token = McpRequestCancellation::new();
            let mut owner = open_task(&cx, &mut client, &mut peer, &token).await;
            let meta = json!({
                "io.modelcontextprotocol/subscriptionId":owner.request_id(),
                "io.modelcontextprotocol/protocolVersion":false,
                "io.modelcontextprotocol/future":{"taskIds":["task-b"]}
            });
            let event = |id: &str| {
                JsonRpcMessage::Request(JsonRpcRequest::notification(
                    "notifications/tasks",
                    Some(json!({
                        "taskId":id, "status":"working", "ttlMs":null,
                        "createdAt":"2026-07-28T12:00:00Z",
                        "lastUpdatedAt":"2026-07-28T12:00:01Z",
                        "_meta":meta
                    })),
                ))
            };
            peer.send_async(&cx, &event("task-a")).await.unwrap();
            let Some(MemorySubscriptionEvent::Task(delivered)) = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap()
            else {
                panic!("expected the accepted Task event");
            };
            assert_eq!(delivered.params.task.base().task_id.as_str(), "task-a");
            assert_eq!(serde_json::to_value(&delivered.params.meta).unwrap(), meta);

            // The inert metadata cannot add task-b to the accepted filter.
            peer.send_async(&cx, &event("task-b")).await.unwrap();
            let error = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap_err();
            assert_eq!(error.code, McpErrorCode::InvalidRequest);
            client.drive_once(&cx, &token).await.unwrap();
            receive(&cx, &mut peer, "notifications/cancelled").await;
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn memory_subscription_task_events_keep_exact_result_source_and_accepted_ids() {
        run(|cx| async move {
            let (transport, mut peer) = create_memory_transport_pair_with_capacity(1);
            peer.send_async(
                &cx,
                &response(
                    1,
                    json!({
                        "resultType":"complete", "supportedVersions":["2026-07-28"],
                        "capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}},
                        "ttlMs":0, "cacheScope":"private",
                    }),
                ),
            )
            .await
            .unwrap();
            let mut client = MemoryClient::builder(info())
                .with_tasks()
                .connect(&cx, transport)
                .await
                .unwrap();
            receive(&cx, &mut peer, "server/discover").await;
            let token = McpRequestCancellation::new();
            let filter = serde_json::from_value::<SubscriptionFilter>(
                json!({"taskIds":["task-a","task-b"]}),
            )
            .unwrap();
            let mut owner = client.subscribe(&cx, &token, filter).await.unwrap();
            let request = receive(&cx, &mut peer, "subscriptions/listen").await;
            assert_eq!(
                request.params.unwrap()["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                    ["io.modelcontextprotocol/tasks"],
                json!({})
            );
            peer.send_async(&cx, &acknowledgement(2, json!({"taskIds":["task-a"]})))
                .await
                .unwrap();
            let Some(MemorySubscriptionEvent::Acknowledged { unsupported, .. }) = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap()
            else {
                panic!("expected Tasks acknowledgement");
            };
            assert_eq!(unsupported.additional["taskIds"], json!(["task-b"]));
            let source = br#"{"jsonrpc":"2.0","method":"notifications/tasks","params":{"taskId":"task-a","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:01.000Z","ttlMs":60000,"result":{"content":[],"precise":7.30e-2,"huge":18446744073709551617},"_meta":{"io.modelcontextprotocol/subscriptionId":2}}}"#;
            admit_frame(
                &client.executor,
                &mut client.subscriptions,
                &cx,
                (
                    ReceivedTransportFrame::admit(source.to_vec()).unwrap(),
                    Instant::now(),
                ),
            )
            .unwrap();
            let Some(MemorySubscriptionEvent::Task(notification)) = client
                .next_subscription_event(&cx, &token, &mut owner)
                .await
                .unwrap()
            else {
                panic!("expected exact-source Task notification");
            };
            let retained = serde_json::to_string(&notification).unwrap();
            assert!(retained.contains("7.30e-2"));
            assert!(retained.contains("18446744073709551617"));
            let mut foreign = serde_json::from_slice::<Value>(source).unwrap();
            foreign["params"]["taskId"] = json!("task-b");
            let frame =
                ReceivedTransportFrame::admit(serde_json::to_vec(&foreign).unwrap()).unwrap();
            admit_frame(
                &client.executor,
                &mut client.subscriptions,
                &cx,
                (frame, Instant::now()),
            )
            .unwrap();
            assert_eq!(
                client
                    .next_subscription_event(&cx, &token, &mut owner)
                    .await
                    .unwrap_err()
                    .code,
                McpErrorCode::InvalidRequest
            );
            client.drive_once(&cx, &token).await.unwrap();
            receive(&cx, &mut peer, "notifications/cancelled").await;
            ordinary_survives(&cx, &mut client, &mut peer).await;
        });
    }
}
