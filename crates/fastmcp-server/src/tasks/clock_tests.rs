//! Store-authoritative wire time and its independent monotonic deadlines.

#[allow(clippy::wildcard_imports)]
use super::*;

const CREATED: &str = "2026-07-28T12:00:00.000Z";
const BACKWARD: &str = "2001-01-01T00:00:00.001Z";
const FORWARD: &str = "2099-12-31T23:59:59.999Z";

fn timestamp(value: &str) -> FinalTaskTimestamp {
    FinalTaskTimestamp::parse(value).unwrap()
}

fn proposal(id: &str) -> FinalTask {
    FinalTask::Working(FinalTaskBase {
        task_id: FinalTaskId::parse(id).unwrap(),
        status: FinalTaskStatus::Working,
        status_message: Some("prepared status".to_owned()),
        created_at: timestamp("1980-01-01T00:00:00.000Z"),
        last_updated_at: timestamp(FORWARD),
        ttl_ms: Some(final_task_duration(600_000).unwrap()),
        poll_interval_ms: Some(final_task_duration(500).unwrap()),
    })
}

fn descriptor() -> FinalTaskWorkDescriptor {
    FinalTaskWorkDescriptor::new(serde_json::json!({"operation": "clock-test"})).unwrap()
}

struct Fixture {
    store: Arc<InMemoryFinalTaskStore>,
    monotonic: Arc<Mutex<Instant>>,
    wall: Arc<Mutex<Option<FinalTaskTimestamp>>>,
}

impl Fixture {
    fn new(limits: FinalTaskExecutionLimits) -> Self {
        let monotonic = Arc::new(Mutex::new(Instant::now()));
        let monotonic_reader = Arc::clone(&monotonic);
        let wall = Arc::new(Mutex::new(Some(timestamp(CREATED))));
        let wall_reader = Arc::clone(&wall);
        let store = InMemoryFinalTaskStore::with_clock_payload_and_execution_limits(
            4,
            InMemoryFinalTaskStore::DEFAULT_MAX_PAYLOAD_BYTES,
            limits,
            Arc::new(move || *monotonic_reader.lock().unwrap()),
        )
        .unwrap()
        .with_wall_clock(Arc::new(move || {
            wall_reader
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| McpError::internal_error("wall authority unavailable"))
        }))
        .unwrap();
        Self {
            store: Arc::new(store),
            monotonic,
            wall,
        }
    }

    fn set_wall(&self, value: &str) {
        *self.wall.lock().unwrap() = Some(timestamp(value));
    }

    fn advance(&self, duration: StdDuration) {
        *self.monotonic.lock().unwrap() += duration;
    }

    fn create(&self, id: &str) -> FinalTaskSnapshot {
        let task = proposal(id);
        self.store
            .create_task_with_work(task.clone(), final_task_notification(&task), descriptor())
            .unwrap()
    }

    fn assert_notification(&self, snapshot: &FinalTaskSnapshot) {
        let notification = self
            .store
            .latest_notification(&snapshot.task().base().task_id)
            .unwrap();
        assert!(final_tasks_match_exactly(snapshot.task(), &notification.params.task).unwrap());
    }

    fn deadline(&self, snapshot: &FinalTaskSnapshot) -> Instant {
        match self
            .store
            .task_retention_deadline_if_current(
                &snapshot.task().base().task_id,
                snapshot.generation(),
            )
            .unwrap()
            .unwrap()
        {
            FinalTaskRetentionDeadline::Finite(deadline) => deadline,
            FinalTaskRetentionDeadline::Unlimited => panic!("fixture has a finite TTL"),
        }
    }
}

#[test]
fn in_memory_task_creation_overwrites_both_proposed_timestamps() {
    for kind in 0..3 {
        let fixture = Fixture::new(FinalTaskExecutionLimits::default());
        let proposed = proposal("authoritative-create");
        let task_id = proposed.base().task_id.clone();
        let started = *fixture.monotonic.lock().unwrap();
        let principal = Sha256Digest::from_bytes([51; 32]);
        let committed = match kind {
            0 => {
                fixture
                    .store
                    .create_task(proposed.clone(), final_task_notification(&proposed))
                    .unwrap();
                fixture.store.get_task_snapshot(&task_id).unwrap().unwrap()
            }
            1 => fixture
                .store
                .create_task_with_work(
                    proposed.clone(),
                    final_task_notification(&proposed),
                    descriptor(),
                )
                .unwrap(),
            _ => fixture
                .store
                .create_task_with_authenticated_work(
                    proposed.clone(),
                    final_task_notification(&proposed),
                    descriptor(),
                    principal,
                )
                .unwrap(),
        };
        let base = committed.task().base();
        assert_eq!(base.created_at, timestamp(CREATED));
        assert_eq!(base.last_updated_at, timestamp(CREATED));
        assert_eq!(base.task_id, task_id);
        assert_eq!(base.status_message, proposed.base().status_message);
        assert_eq!(base.ttl_ms, proposed.base().ttl_ms);
        assert_eq!(base.poll_interval_ms, proposed.base().poll_interval_ms);
        assert_eq!(committed.creation_generation(), committed.generation());
        assert_eq!(
            committed.authenticated_principal(),
            (kind == 2).then_some(principal)
        );
        assert_eq!(
            fixture.deadline(&committed),
            started + StdDuration::from_secs(600)
        );
        fixture.assert_notification(&committed);
    }
}

#[test]
fn in_memory_task_equal_and_regressing_wall_time_preserves_revision_and_retention() {
    let fixture = Fixture::new(FinalTaskExecutionLimits::default());
    let initial = fixture.create("clock-domains");
    let deadline = fixture.deadline(&initial);
    let initial_budget = fixture
        .store
        .task_execution_budget_if_current(&initial)
        .unwrap()
        .unwrap();
    let mut current = initial.clone();

    for (index, wall) in [CREATED, BACKWARD, FORWARD].into_iter().enumerate() {
        fixture.set_wall(wall);
        fixture.advance(StdDuration::from_millis(10));
        let mut base = current.task().base().clone();
        base.last_updated_at = timestamp("1970-01-01T00:00:00.000Z");
        base.status_message = Some(format!("update {index}"));
        let next = FinalTask::Working(base);
        if index == 0 {
            fixture
                .store
                .replace_task(next.clone(), final_task_notification(&next))
                .unwrap();
        } else {
            assert!(
                fixture
                    .store
                    .replace_task_if_current(&current, next.clone(), final_task_notification(&next))
                    .unwrap()
            );
        }
        let committed = fixture
            .store
            .get_task_snapshot(&initial.task().base().task_id)
            .unwrap()
            .unwrap();
        assert_eq!(committed.task().base().created_at, timestamp(CREATED));
        assert_eq!(committed.task().base().last_updated_at, timestamp(wall));
        assert!(committed.generation() > current.generation());
        assert_eq!(
            committed.creation_generation(),
            initial.creation_generation()
        );
        assert_eq!(fixture.deadline(&committed), deadline);
        assert_eq!(
            fixture
                .store
                .task_execution_budget_if_current(&committed)
                .unwrap()
                .unwrap()
                .total_deadline(),
            initial_budget.total_deadline(),
        );
        fixture.assert_notification(&committed);
        current = committed;
    }

    // A regressing wire value does not make a stale comparison current again.
    let stale = FinalTask::Working(initial.task().base().clone());
    assert!(
        !fixture
            .store
            .replace_task_if_current(&initial, stale.clone(), final_task_notification(&stale),)
            .unwrap()
    );
    assert!(
        final_tasks_match_exactly(
            fixture
                .store
                .get_task_snapshot(&initial.task().base().task_id)
                .unwrap()
                .unwrap()
                .task(),
            current.task(),
        )
        .unwrap()
    );
}

#[test]
fn in_memory_task_input_and_fenced_worker_transitions_stamp_exact_receipts() {
    let fixture = Fixture::new(FinalTaskExecutionLimits::default());
    let initial = fixture.create("clock-input-worker");
    let deadline = fixture.deadline(&initial);
    let mut base = initial.task().base().clone();
    base.status = FinalTaskStatus::InputRequired;
    let input = FinalTask::InputRequired {
        base,
        input_requests: serde_json::from_value(serde_json::json!({
            "roots": {"method": "roots/list"}
        }))
        .unwrap(),
    };
    fixture.set_wall(BACKWARD);
    let input = fixture
        .store
        .replace_task_and_clear_input_if_current(
            &initial,
            input.clone(),
            final_task_notification(&input),
        )
        .unwrap()
        .unwrap();
    assert_eq!(input.task().base().last_updated_at, timestamp(BACKWARD));
    fixture.assert_notification(&input);

    let mut base = input.task().base().clone();
    base.status = FinalTaskStatus::Working;
    let resumed = FinalTask::Working(base);
    let inputs = serde_json::from_value(serde_json::json!({"roots": {"roots": []}})).unwrap();
    fixture.set_wall(FORWARD);
    let resumed = fixture
        .store
        .replace_task_and_append_input_if_current(
            &input,
            resumed.clone(),
            final_task_notification(&resumed),
            inputs,
        )
        .unwrap()
        .unwrap();
    assert_eq!(resumed.task().base().last_updated_at, timestamp(FORWARD));
    fixture.assert_notification(&resumed);
    let claim = fixture
        .store
        .take_input_handoff_for_owner_if_current(&resumed, "worker")
        .unwrap()
        .unwrap();
    let fence = fixture
        .store
        .begin_handoff_dispatch_for_owner_if_current(&claim.task_id, claim.generation, "worker")
        .unwrap()
        .unwrap();

    let mut base = resumed.task().base().clone();
    base.status_message = Some("still working".to_owned());
    let working = FinalTask::Working(base);
    fixture.set_wall(CREATED);
    let working = fixture
        .store
        .update_working_status_for_handoff_if_current(
            &resumed,
            "worker",
            fence,
            working.clone(),
            final_task_notification(&working),
        )
        .unwrap()
        .unwrap();
    assert_eq!(working.task().base().last_updated_at, timestamp(CREATED));
    assert!(working.generation() > resumed.generation());
    fixture.assert_notification(&working);

    let mut base = working.task().base().clone();
    base.status = FinalTaskStatus::Completed;
    let completed = FinalTask::Completed {
        base,
        result: serde_json::from_value(serde_json::json!({
            "content": [], "isError": false, "vendorResult": {"exact": 9007199254740993u64}
        }))
        .unwrap(),
    };
    fixture.set_wall(BACKWARD);
    let completed = fixture
        .store
        .replace_task_and_clear_input_for_handoff_if_current(
            &working,
            "worker",
            fence,
            false,
            completed.clone(),
            final_task_notification(&completed),
        )
        .unwrap()
        .unwrap();
    assert_eq!(completed.task().base().created_at, timestamp(CREATED));
    assert_eq!(completed.task().base().last_updated_at, timestamp(BACKWARD));
    assert_eq!(fixture.deadline(&completed), deadline);
    assert_eq!(
        serde_json::to_value(completed.task()).unwrap()["result"]["vendorResult"]["exact"],
        9007199254740993u64
    );
    fixture.assert_notification(&completed);
}

#[test]
fn in_memory_task_cancellation_and_expiry_stamp_the_committed_transition() {
    for elected in [false, true] {
        let fixture = Fixture::new(FinalTaskExecutionLimits::default());
        let initial = fixture.create("clock-cancel");
        if elected {
            fixture
                .store
                .take_initial_work_handoff_for_owner_if_current(&initial, "worker")
                .unwrap()
                .unwrap();
            fixture
                .store
                .begin_handoff_dispatch_for_owner_if_current(
                    &initial.task().base().task_id,
                    initial.generation(),
                    "worker",
                )
                .unwrap()
                .unwrap();
        }
        let mut base = initial.task().base().clone();
        base.status = FinalTaskStatus::Cancelled;
        let cancelled = FinalTask::Cancelled(base);
        fixture.set_wall(FORWARD);
        let receipt = fixture
            .store
            .request_cancellation_and_clear_input_if_current(
                &initial,
                cancelled.clone(),
                final_task_notification(&cancelled),
            )
            .unwrap()
            .unwrap();
        let committed = if elected {
            // Intent leaves the elected worker's visible snapshot unchanged.
            assert!(final_tasks_match_exactly(receipt.task(), initial.task()).unwrap());
            fixture.advance(IN_MEMORY_FINAL_TASK_HANDOFF_LEASE);
            fixture.set_wall(BACKWARD);
            fixture
                .store
                .get_task_snapshot(&initial.task().base().task_id)
                .unwrap()
                .unwrap()
        } else {
            receipt
        };
        assert!(matches!(committed.task(), FinalTask::Cancelled(_)));
        assert_eq!(committed.task().base().created_at, timestamp(CREATED));
        assert_eq!(
            committed.task().base().last_updated_at,
            timestamp(if elected { BACKWARD } else { FORWARD })
        );
        fixture.assert_notification(&committed);
    }

    let limits = FinalTaskExecutionLimits::new(
        StdDuration::from_millis(100),
        StdDuration::from_millis(50),
        2,
    )
    .unwrap();
    let fixture = Fixture::new(limits);
    let initial = fixture.create("clock-execution-expiry");
    let deadline = fixture.deadline(&initial);
    fixture.set_wall(BACKWARD);
    fixture.advance(StdDuration::from_millis(100));
    let expired = fixture
        .store
        .expire_task_execution_if_current(&initial)
        .unwrap()
        .unwrap();
    assert!(matches!(expired.task(), FinalTask::Failed { .. }));
    assert_eq!(expired.task().base().created_at, timestamp(CREATED));
    assert_eq!(expired.task().base().last_updated_at, timestamp(BACKWARD));
    assert_eq!(fixture.deadline(&expired), deadline);
    fixture.assert_notification(&expired);
}

#[test]
fn in_memory_task_wall_failure_precedes_all_retained_state_changes() {
    let fixture = Fixture::new(FinalTaskExecutionLimits::default());
    let initial = fixture.create("clock-failure");
    let observe = || {
        let state = fixture.store.state.lock().unwrap();
        (
            serde_json::to_value(&state.tasks).unwrap(),
            serde_json::to_value(&state.latest_notifications).unwrap(),
            state.generations.clone(),
            state.next_generation,
            state.retention_expirations.clone(),
            state.execution_budgets.clone(),
            state.payload_accounting.total,
        )
    };
    let before = observe();
    *fixture.wall.lock().unwrap() = None;
    let mut base = initial.task().base().clone();
    base.status_message = Some("must not commit".to_owned());
    let replacement = FinalTask::Working(base);
    assert!(
        fixture
            .store
            .replace_task_and_clear_input_if_current(
                &initial,
                replacement.clone(),
                final_task_notification(&replacement),
            )
            .is_err()
    );
    assert_eq!(observe(), before);

    // Even maintenance preceding a new create must not remove expired state
    // when the other clock in the same transition cannot be obtained.
    fixture.advance(StdDuration::from_secs(600));
    let other = proposal("clock-failure-new");
    assert!(
        fixture
            .store
            .create_task_with_work(other.clone(), final_task_notification(&other), descriptor(),)
            .is_err()
    );
    assert_eq!(observe(), before);
    fixture.set_wall(FORWARD);
    assert!(
        fixture
            .store
            .get_task_snapshot(&initial.task().base().task_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn in_memory_task_clock_callbacks_run_under_the_transition_lock() {
    let holder: Arc<Mutex<Option<Weak<InMemoryFinalTaskStore>>>> = Arc::new(Mutex::new(None));
    let events = Arc::new(Mutex::new(Vec::new()));
    let monotonic_holder = Arc::clone(&holder);
    let monotonic_events = Arc::clone(&events);
    let wall_holder = Arc::clone(&holder);
    let wall_events = Arc::clone(&events);
    let now = Instant::now();
    let store = Arc::new(
        InMemoryFinalTaskStore::with_clocks(
            1,
            Arc::new(move || {
                let store = monotonic_holder
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .upgrade()
                    .unwrap();
                assert!(matches!(
                    store.state.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                monotonic_events.lock().unwrap().push("monotonic");
                now
            }),
            Arc::new(move || {
                let store = wall_holder
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .upgrade()
                    .unwrap();
                assert!(matches!(
                    store.state.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                wall_events.lock().unwrap().push("wall");
                Ok(timestamp(CREATED))
            }),
        )
        .unwrap(),
    );
    *holder.lock().unwrap() = Some(Arc::downgrade(&store));
    let proposed = proposal("locked-clocks");
    store
        .create_task(proposed.clone(), final_task_notification(&proposed))
        .unwrap();
    assert_eq!(*events.lock().unwrap(), ["monotonic", "wall"]);
}
