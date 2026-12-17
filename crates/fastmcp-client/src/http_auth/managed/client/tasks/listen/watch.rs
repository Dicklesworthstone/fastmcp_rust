//! Task snapshots joined to a live, acknowledged subscription.
//!
//! The second snapshot, after acknowledgement, closes the gap between the
//! initial tasks/get and listener admission. Events trigger reconciliation;
//! they are not used to roll a newer snapshot back to an older task state.

use std::ops::ControlFlow;

use asupersync::Cx;
use fastmcp_core::{McpError, McpRequestCancellation};
use fastmcp_protocol::tasks_extension::task_subscription_ids;
use fastmcp_protocol::{RequestId, SubscriptionFilter};

use super::super::{
    CallbackBoundary, MAX_TASK_RESPONSE_BYTES, ManagedHttpClient, ManagedHttpClientError,
    ManagedTaskObservation, TaskCall, TaskResult, checkpoint, task_sse_limits,
};
use super::{EventBudget, MAX_NOTIFICATIONS, MAX_PAYLOAD_BYTES, refusal};
use crate::http_executor::ModernHttpSubscriptionListenEvent;
use crate::{
    ClientHttpConnectionError, FinalGetTaskResult, FinalTask, FinalTaskId, HttpClient,
    HttpClientError, catch_client_callback_unwind,
};

// An incremental consumer may observe more updates than the final-only wait,
// while retaining the same aggregate payload and original-operation ceilings.
const MAX_OBSERVED_NOTIFICATIONS: usize = 16_384;

/// One admitted event from a managed, reconciled Task observation.
///
/// Snapshots come from authoritative `tasks/get` responses. Subscription
/// notifications are hints that trigger those reads, never published state.
#[derive(Clone, Copy, Debug)]
pub enum ManagedTaskWatchEvent<'a> {
    /// The initial snapshot or a later authoritative reconciliation. Repeated
    /// snapshots are delivered too; consumers may deduplicate their output.
    Snapshot(&'a FinalTask),
    /// The accepted Task filter, before the mandatory post-acknowledgement read.
    Acknowledged(&'a SubscriptionFilter),
}

/// Why one managed Task observation ended, with its latest admitted snapshot.
///
/// Only `Terminal` signals an automatic stop based on terminal Task state.
/// Neither local observer stop nor clean subscription completion cancels remote
/// work or establishes a new Task state.
#[derive(Debug)]
pub enum ManagedTaskWatchOutcome {
    /// The Task is completed, failed, or cancelled. Inspect its exact variant.
    Terminal(FinalGetTaskResult),
    /// The observer returned `ControlFlow::Break(())`; no further read was sent.
    /// This takes precedence even when the delivered snapshot is terminal.
    ObserverStopped(FinalGetTaskResult),
    /// The subscription completed normally and one final authoritative read
    /// still found a nonterminal Task. A caller may explicitly start another
    /// bounded observation; this invocation performs no reconnect or retry.
    StreamEnded(FinalGetTaskResult),
}

type Observer<'a> =
    &'a mut (dyn for<'event> FnMut(ManagedTaskWatchEvent<'event>) -> ControlFlow<()> + Send);

pub(in super::super::super) struct WatchRequest<'a> {
    task_id: FinalTaskId,
    budget: EventBudget,
    observer: Option<Observer<'a>>,
}

fn require_watched_task(
    filter: &SubscriptionFilter,
    task_id: &FinalTaskId,
) -> Result<(), HttpClientError> {
    let accepted = task_subscription_ids(filter)
        .map_err(|_| refusal("Invalid managed task watch acknowledgement"))?;
    if accepted.is_some_and(|ids| ids.iter().any(|id| id == task_id)) {
        Ok(())
    } else {
        Err(refusal(
            "Managed task watch did not acknowledge the requested task",
        ))
    }
}

impl<'a> WatchRequest<'a> {
    fn new(
        task_id: FinalTaskId,
        max_notifications: usize,
        max_payload_bytes: usize,
    ) -> Result<Self, ManagedHttpClientError> {
        Self::with_observer(task_id, max_notifications, max_payload_bytes, None)
    }

    fn with_observer(
        task_id: FinalTaskId,
        max_notifications: usize,
        max_payload_bytes: usize,
        observer: Option<Observer<'a>>,
    ) -> Result<Self, ManagedHttpClientError> {
        let notification_limit = if observer.is_some() {
            MAX_OBSERVED_NOTIFICATIONS
        } else {
            MAX_NOTIFICATIONS
        };
        if !(1..=notification_limit).contains(&max_notifications)
            || !(1..=MAX_PAYLOAD_BYTES).contains(&max_payload_bytes)
        {
            return Err(ManagedHttpClientError::InvalidPolicy);
        }
        Ok(Self {
            task_id,
            budget: EventBudget {
                notifications: max_notifications,
                remaining_bytes: max_payload_bytes,
            },
            observer,
        })
    }

    fn finishes_on(&self, task: &FinalTask) -> bool {
        match task {
            FinalTask::Working(_) => false,
            FinalTask::InputRequired { .. } => self.observer.is_none(),
            FinalTask::Completed { .. } | FinalTask::Failed { .. } | FinalTask::Cancelled(_) => {
                true
            }
        }
    }

    fn completed(&self, latest: FinalGetTaskResult) -> TaskResult {
        if self.observer.is_some() {
            TaskResult::ObservedWatch(Box::new(ManagedTaskWatchOutcome::Terminal(latest)))
        } else {
            TaskResult::Get(Box::new(latest))
        }
    }

    async fn publish(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        boundary: &CallbackBoundary,
        observation: &ManagedTaskObservation,
        event: ManagedTaskWatchEvent<'_>,
    ) -> Result<bool, HttpClientError> {
        let Some(observer) = self.observer.as_deref_mut() else {
            return Ok(false);
        };
        // Even a buffered ACK or ready GET must give both managed guards a
        // turn before host code. Retention and sealed credential authority are
        // checked again immediately around the synchronous callback itself.
        asupersync::runtime::yield_now().await;
        checkpoint(cx, cancellation)?;
        boundary.check(cx).map_err(HttpClientError::CoreResult)?;
        observation.ensure_live(cx)?;
        let observed = catch_client_callback_unwind(|| observer(event));
        boundary.check(cx).map_err(HttpClientError::CoreResult)?;
        observation.ensure_live(cx)?;
        let decision = observed.map_err(|_| {
            HttpClientError::CoreResult(McpError::internal_error(
                "Managed task observation callback failed",
            ))
        })?;
        // A callback may synchronously close its session, cancel this request,
        // or revoke its credential. Admit no following read in that same poll.
        asupersync::runtime::yield_now().await;
        checkpoint(cx, cancellation)?;
        boundary.check(cx).map_err(HttpClientError::CoreResult)?;
        observation.ensure_live(cx)?;
        Ok(decision.is_break())
    }

    async fn snapshot(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        client: &mut HttpClient,
        request_id: RequestId,
    ) -> Result<FinalGetTaskResult, HttpClientError> {
        // Give BOTH managed guards a turn before another POST. An earlier I/O
        // poll can finish after logout/expiry even with an otherwise live Cx.
        asupersync::runtime::yield_now().await;
        checkpoint(cx, cancellation)?;
        if self.budget.remaining_bytes == 0 {
            return Err(refusal("Managed task watch payload limit exceeded"));
        }
        // The native limit counts the whole response, including its JSON-RPC
        // envelope. The aggregate budget below counts the typed payload only;
        // using its remainder as a wire limit rejects an exact-fitting payload.
        let result = client
            .connection
            .get_task_final(
                cx,
                request_id,
                self.task_id.clone(),
                MAX_TASK_RESPONSE_BYTES,
            )
            .await
            .map_err(HttpClientError::Connection)?;
        // Count snapshot bytes too, not just stream notifications. No second
        // representation is retained by the shared counting sink.
        self.budget.charge(&result, false)?;
        asupersync::runtime::yield_now().await;
        checkpoint(cx, cancellation)?;
        Ok(result)
    }

    pub(in super::super) async fn dispatch(
        mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        client: &mut HttpClient,
        request_id: RequestId,
        boundary: &CallbackBoundary,
    ) -> Result<TaskResult, HttpClientError> {
        let first = Box::pin(self.snapshot(cx, cancellation, client, request_id)).await?;
        let mut observation = ManagedTaskObservation::new(cx, &self.task_id, first)?;
        if self
            .publish(
                cx,
                cancellation,
                boundary,
                &observation,
                ManagedTaskWatchEvent::Snapshot(&observation.latest.task),
            )
            .await?
        {
            return Ok(TaskResult::ObservedWatch(Box::new(
                ManagedTaskWatchOutcome::ObserverStopped(observation.latest),
            )));
        }
        if self.finishes_on(&observation.latest.task) {
            return Ok(self.completed(observation.latest));
        }

        let mut filter = SubscriptionFilter::default();
        super::set_task_subscription_ids(&mut filter, vec![self.task_id.clone()])
            .map_err(|_| refusal("Invalid managed task watch filter"))?;
        if self.budget.remaining_bytes == 0 {
            return Err(refusal("Managed task watch payload limit exceeded"));
        }
        // Frame overhead is bounded independently of admitted event payloads.
        let limits = task_sse_limits()?;
        let listen_id = client.next_request_id()?;
        let mut listener = observation
            .guard(
                cx,
                client
                    .connection
                    .open_subscriptions_listener(cx, listen_id, filter, limits),
            )
            .await?
            .map_err(HttpClientError::Connection)?;
        let mut acknowledged = false;
        loop {
            // No periodic tasks/get while quiet; the native stream and the
            // original managed operation retain their finite idle/deadline bounds.
            asupersync::runtime::yield_now().await;
            checkpoint(cx, cancellation)?;
            let event = observation
                .guard(cx, listener.next_event(cx))
                .await?
                .map_err(|error| {
                    HttpClientError::Connection(ClientHttpConnectionError::SubscriptionsListen(
                        error,
                    ))
                })?
                .ok_or_else(|| refusal("Managed task watch ended without a terminal result"))?;
            self.budget.admit(&event)?;
            if matches!(event, ModernHttpSubscriptionListenEvent::Cancelled { .. }) {
                // The peer ended the observation stream, not the durable Task.
                // Do not turn this explicit terminal into another tasks/get.
                return Err(HttpClientError::CoreResult(McpError::request_cancelled()));
            }
            let ended = match &event {
                ModernHttpSubscriptionListenEvent::Acknowledged { accepted_filter }
                    if !acknowledged =>
                {
                    require_watched_task(accepted_filter, &self.task_id)?;
                    acknowledged = true;
                    if self
                        .publish(
                            cx,
                            cancellation,
                            boundary,
                            &observation,
                            ManagedTaskWatchEvent::Acknowledged(accepted_filter),
                        )
                        .await?
                    {
                        listener.cancel();
                        return Ok(TaskResult::ObservedWatch(Box::new(
                            ManagedTaskWatchOutcome::ObserverStopped(observation.latest),
                        )));
                    }
                    false
                }
                ModernHttpSubscriptionListenEvent::TaskNotification(notification)
                    if acknowledged && notification.params.task.base().task_id == self.task_id =>
                {
                    crate::task_wait::admit_identity(
                        &observation.latest.task,
                        &notification.params.task,
                    )
                    .map_err(HttpClientError::CoreResult)?;
                    false
                }
                ModernHttpSubscriptionListenEvent::Terminal { .. } if acknowledged => true,
                _ => return Err(refusal("Unexpected event on a managed task watch")),
            };
            drop(event);

            // Always reconcile after ACK, even without a status notification:
            // completion can precede listener admission and never emit one here.
            // Reconcile notifications as hints, so a buffered old Working event
            // cannot overwrite a later input-required or terminal snapshot.
            let request_id = client.next_request_id()?;
            let current = observation
                .guard(
                    cx,
                    Box::pin(self.snapshot(cx, cancellation, client, request_id)),
                )
                .await??;
            observation.accept(cx, current)?;
            if self
                .publish(
                    cx,
                    cancellation,
                    boundary,
                    &observation,
                    ManagedTaskWatchEvent::Snapshot(&observation.latest.task),
                )
                .await?
            {
                listener.cancel();
                return Ok(TaskResult::ObservedWatch(Box::new(
                    ManagedTaskWatchOutcome::ObserverStopped(observation.latest),
                )));
            }
            if self.finishes_on(&observation.latest.task) {
                listener.cancel();
                return Ok(self.completed(observation.latest));
            }
            if ended {
                if self.observer.is_some() {
                    return Ok(TaskResult::ObservedWatch(Box::new(
                        ManagedTaskWatchOutcome::StreamEnded(observation.latest),
                    )));
                }
                // Stream completion is not task completion. The final snapshot
                // closes that last race without reconnecting or inventing success.
                return Err(refusal(
                    "Managed task watch ended while the task is still working",
                ));
            }
        }
    }
}

impl ManagedHttpClient {
    /// Observes authoritative snapshots of one Task through one live subscription.
    ///
    /// The observer receives the initial `Snapshot`, then `Acknowledged`, then
    /// a fresh `Snapshot` fetched after acknowledgement. Each later admitted
    /// notification triggers another authoritative read; its untrusted state is
    /// never presented as a snapshot. Repeated snapshots are delivered so the
    /// consumer can choose its own output deduplication. Input-required state
    /// continues observation without invoking input handlers or sending updates.
    /// A terminal Task is delivered once and ends the invocation.
    ///
    /// Return `ControlFlow::Break(())` to stop locally. Stopping at the initial
    /// snapshot opens no subscription; stopping at acknowledgement sends no
    /// reconciliation request. The result distinguishes this stop, an actual
    /// terminal Task, and a clean subscription completion whose final snapshot
    /// remains nonterminal. Only the last case is `StreamEnded`; failed reads,
    /// malformed events, premature EOF and peer cancellation remain errors.
    /// Reconnecting requires a separate explicit invocation. No failed request,
    /// tool creation, input update, or remote cancellation is ever retried here.
    ///
    /// One original credential and operation deadline cover the complete call.
    /// Every published snapshot retains the original Task ID and creation
    /// instant, and current retention bounds reads, quiet ingress and callbacks.
    /// Authoritative TTL changes are accepted only while the old snapshot lives.
    /// Session, credential, request cancellation and retention are checked before
    /// and after each callback. A callback panic becomes a sanitized error.
    /// Callbacks must not block; their already-performed effects cannot be undone
    /// when a later event, callback or enclosing operation fails. No live response
    /// owner or credential escapes to application code.
    ///
    /// Requires `with_tasks`, 1..=16,384 admitted notifications INCLUDING the
    /// acknowledgement, and 1..=128 MiB of aggregate encoded snapshot and event
    /// payloads. Snapshot callbacks and the clean terminal spend bytes but no
    /// notification slots; every native response also retains its 8 MiB ceiling.
    /// These are independent per-invocation ceilings, not a promised count of
    /// changed snapshots. Invalid limits refuse before credential acquisition.
    pub async fn observe_task_final(
        &mut self,
        cx: &Cx,
        task_id: FinalTaskId,
        max_notifications: usize,
        max_payload_bytes: usize,
        observer: &mut (
                 dyn for<'event> FnMut(ManagedTaskWatchEvent<'event>) -> ControlFlow<()> + Send
             ),
    ) -> Result<ManagedTaskWatchOutcome, ManagedHttpClientError> {
        self.observe_task_final_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            task_id,
            max_notifications,
            max_payload_bytes,
            observer,
        )
        .await
    }

    /// Observes with request-local cancellation, leaving sibling login users live.
    /// See [`Self::observe_task_final`] for callback ordering and all bounds.
    pub async fn observe_task_final_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
        max_notifications: usize,
        max_payload_bytes: usize,
        observer: &mut (
                 dyn for<'event> FnMut(ManagedTaskWatchEvent<'event>) -> ControlFlow<()> + Send
             ),
    ) -> Result<ManagedTaskWatchOutcome, ManagedHttpClientError> {
        self.admit_tasks(cx, cancellation)?;
        let request = WatchRequest::with_observer(
            task_id,
            max_notifications,
            max_payload_bytes,
            Some(observer),
        )?;
        match self
            .perform_task(cx, cancellation, TaskCall::Watch(request))
            .await?
        {
            TaskResult::ObservedWatch(result) => Ok(*result),
            _ => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }

    /// Watches one task until it needs input, completes, fails or is cancelled.
    ///
    /// Fetches a snapshot first. If it is Working, opens one Tasks subscription
    /// and fetches AGAIN after its acknowledgement. This second fetch catches
    /// completion between the first snapshot and listener admission, even when
    /// no notification is emitted. Subsequent admitted notifications trigger
    /// fresh snapshots; buffered notifications never overwrite newer state.
    /// No periodic polling is performed while the subscription is quiet.
    /// Every snapshot retains the original Task ID and creation instant. Finite
    /// Task retention bounds opening, quiet ingress, and reconciliation; an
    /// authoritative TTL change is accepted only while the prior snapshot is
    /// still live. Even an actionable first snapshot must have live retention.
    ///
    /// A successful result is never Working, but is not necessarily a successful
    /// task: inspect `result.task` for InputRequired, Completed, Failed or Cancelled.
    /// A subscription terminal triggers one last snapshot; if it is still Working,
    /// the watch fails. Missing acknowledgement of the requested task, premature
    /// EOF, invalid input, and exhausted limits are also errors, not partial success.
    ///
    /// One original credential and the client's finite operation deadline cover
    /// acquisition, discovery, every snapshot and the entire listen. No refresh,
    /// reconnect, failed-request retry, task update or remote cancellation is
    /// performed inside the watch. Cancellation or abandonment drops both owned
    /// responses and discards the connection without closing the shared login.
    /// A successful watch closes its local listen and may reuse discovery later.
    ///
    /// Requires `with_tasks`, 1..=1024 notifications INCLUDING the acknowledgement,
    /// and 1..=128 MiB of aggregate encoded snapshot and event payloads. Terminals
    /// and snapshots consume bytes, not notification slots. Each native response
    /// retains its separate 8 MiB ceiling. Limits refuse before acquiring a grant.
    /// The initial snapshot, one subscription, and at most one reconciliation per
    /// admitted event are sent, all with distinct request IDs. No history is kept.
    pub async fn watch_task_final(
        &mut self,
        cx: &Cx,
        task_id: FinalTaskId,
        max_notifications: usize,
        max_payload_bytes: usize,
    ) -> Result<FinalGetTaskResult, ManagedHttpClientError> {
        self.watch_task_final_with_cancellation(
            cx,
            &McpRequestCancellation::new(),
            task_id,
            max_notifications,
            max_payload_bytes,
        )
        .await
    }

    /// Watches with request-local cancellation, leaving sibling login users live.
    pub async fn watch_task_final_with_cancellation(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        task_id: FinalTaskId,
        max_notifications: usize,
        max_payload_bytes: usize,
    ) -> Result<FinalGetTaskResult, ManagedHttpClientError> {
        self.admit_tasks(cx, cancellation)?;
        let request = WatchRequest::new(task_id, max_notifications, max_payload_bytes)?;
        match self
            .perform_task(cx, cancellation, TaskCall::Watch(request))
            .await?
        {
            TaskResult::Get(result) => Ok(*result),
            _ => Err(ManagedHttpClientError::InvalidPolicy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id() -> FinalTaskId {
        FinalTaskId::parse("watched-task").unwrap()
    }

    #[test]
    fn watch_bounds_admit_the_ceiling_but_never_clamp_invalid_limits() {
        assert!(WatchRequest::new(id(), MAX_NOTIFICATIONS, MAX_PAYLOAD_BYTES).is_ok());
        for (count, bytes) in [
            (0, 1),
            (1, 0),
            (MAX_NOTIFICATIONS + 1, 1),
            (1, MAX_PAYLOAD_BYTES + 1),
            (usize::MAX, usize::MAX),
        ] {
            assert!(matches!(
                WatchRequest::new(id(), count, bytes),
                Err(ManagedHttpClientError::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn incremental_observation_has_an_explicit_larger_notification_ceiling() {
        let mut observer = |_: ManagedTaskWatchEvent<'_>| ControlFlow::Continue(());
        assert!(
            WatchRequest::with_observer(
                id(),
                MAX_OBSERVED_NOTIFICATIONS,
                MAX_PAYLOAD_BYTES,
                Some(&mut observer),
            )
            .is_ok()
        );
        for (count, bytes) in [
            (0, 1),
            (1, 0),
            (MAX_OBSERVED_NOTIFICATIONS + 1, 1),
            (1, MAX_PAYLOAD_BYTES + 1),
        ] {
            assert!(matches!(
                WatchRequest::with_observer(id(), count, bytes, Some(&mut observer)),
                Err(ManagedHttpClientError::InvalidPolicy),
            ));
        }
        assert!(WatchRequest::new(id(), MAX_OBSERVED_NOTIFICATIONS, MAX_PAYLOAD_BYTES).is_err());
    }

    #[test]
    fn empty_or_absent_accepted_task_selection_cannot_establish_a_watch() {
        for ids in [None, Some(vec![]), Some(vec![id()])] {
            let accepted = ids.as_ref().is_some_and(|ids| !ids.is_empty());
            let mut filter = SubscriptionFilter::default();
            if let Some(ids) = ids {
                super::super::set_task_subscription_ids(&mut filter, ids).unwrap();
            }
            let before = serde_json::to_value(&filter).unwrap();
            assert_eq!(require_watched_task(&filter, &id()).is_ok(), accepted);
            assert_eq!(serde_json::to_value(filter).unwrap(), before);
        }
    }

    #[test]
    fn acknowledgement_checks_exact_task_identity_without_reflecting_it() {
        let mut filter = SubscriptionFilter::default();
        super::super::set_task_subscription_ids(&mut filter, vec![id()]).unwrap();
        require_watched_task(&filter, &id()).unwrap();
        let other = FinalTaskId::parse("private-other-task").unwrap();
        let error = require_watched_task(&filter, &other).unwrap_err();
        assert!(!format!("{error:?}").contains("private-other-task"));
        require_watched_task(&filter, &id()).unwrap();
    }

    #[test]
    fn snapshot_bytes_share_event_budget_without_spending_notification_slots() {
        let value: FinalGetTaskResult = serde_json::from_value(json!({
            "resultType":"complete", "taskId":"watched-task", "status":"working",
            "createdAt":"2026-07-28T12:00:00.000Z",
            "lastUpdatedAt":"2026-07-28T12:00:00.000Z", "ttlMs":60000
        }))
        .unwrap();
        let bytes = serde_json::to_vec(&value).unwrap().len();
        for (remaining, fits) in [(bytes, true), (bytes - 1, false)] {
            let mut watch = WatchRequest::new(id(), 1, remaining).unwrap();
            assert_eq!(watch.budget.charge(&value, false).is_ok(), fits);
            assert_eq!(watch.budget.notifications, 1);
            assert_eq!(
                watch.budget.remaining_bytes,
                if fits { 0 } else { remaining }
            );
        }
    }
}
