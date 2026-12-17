use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};

struct Gate {
    open: AtomicBool,
    waiter: Mutex<Option<Waker>>,
}

impl Gate {
    fn new() -> Self {
        Self {
            open: AtomicBool::new(true),
            waiter: Mutex::new(None),
        }
    }

    fn close(&self) {
        let _waiter = self.waiter.lock().unwrap();
        self.open.store(false, Ordering::SeqCst);
    }

    fn release(&self) {
        let waiter = {
            let mut waiter = self.waiter.lock().unwrap();
            self.open.store(true, Ordering::SeqCst);
            waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    async fn wait(&self) {
        std::future::poll_fn(|cx| {
            let mut waiter = self.waiter.lock().unwrap();
            if self.open.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                *waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

type Hook = Box<dyn FnOnce() + Send>;

struct AsyncControlStore {
    inner: InMemoryFinalTaskStore,
    metadata_gate: Gate,
    payload_gate: Gate,
    request_prewrite_gate: Gate,
    write_gate: Gate,
    audit_gate: Gate,
    retention_receipt_gate: Gate,
    application_receipt_gate: Gate,
    application_intent_gate: Gate,
    metadata_calls: AtomicUsize,
    payload_calls: AtomicUsize,
    update_calls: AtomicUsize,
    cancel_calls: AtomicUsize,
    intent_reads: AtomicUsize,
    committed_writes: AtomicUsize,
    retention_calls: AtomicUsize,
    audit_calls: AtomicUsize,
    synchronous_calls: AtomicUsize,
    change_principal: AtomicBool,
    strip_operation: AtomicBool,
    lie_about_cancellation: AtomicBool,
    cancel_write_with_error: AtomicBool,
    wait_for_request_cancellation: AtomicBool,
    request_cancellation_observed: AtomicBool,
    before_request_write: Mutex<Option<Hook>>,
    after_write: Mutex<Option<Hook>>,
    before_intent_read: Mutex<Option<Hook>>,
    audit_override: Mutex<Option<TaskRetentionAuditPage>>,
    substitute_retention_receipt: AtomicBool,
    fail_reclamation_after_write: AtomicBool,
    omit_request_admission: AtomicBool,
    omit_application_admission: AtomicBool,
    substitute_application_receipt: AtomicBool,
    fail_application_after_write: AtomicBool,
    request_expiry_calls: AtomicUsize,
    application_expiry_calls: AtomicUsize,
    application_readback: Mutex<Option<FinalTaskSnapshot>>,
}

impl AsyncControlStore {
    fn new() -> Self {
        Self {
            inner: InMemoryFinalTaskStore::default(),
            metadata_gate: Gate::new(),
            payload_gate: Gate::new(),
            request_prewrite_gate: Gate::new(),
            write_gate: Gate::new(),
            audit_gate: Gate::new(),
            retention_receipt_gate: Gate::new(),
            application_receipt_gate: Gate::new(),
            application_intent_gate: Gate::new(),
            metadata_calls: AtomicUsize::new(0),
            payload_calls: AtomicUsize::new(0),
            update_calls: AtomicUsize::new(0),
            cancel_calls: AtomicUsize::new(0),
            intent_reads: AtomicUsize::new(0),
            committed_writes: AtomicUsize::new(0),
            retention_calls: AtomicUsize::new(0),
            audit_calls: AtomicUsize::new(0),
            synchronous_calls: AtomicUsize::new(0),
            change_principal: AtomicBool::new(false),
            strip_operation: AtomicBool::new(false),
            lie_about_cancellation: AtomicBool::new(false),
            cancel_write_with_error: AtomicBool::new(false),
            wait_for_request_cancellation: AtomicBool::new(false),
            request_cancellation_observed: AtomicBool::new(false),
            before_request_write: Mutex::new(None),
            after_write: Mutex::new(None),
            before_intent_read: Mutex::new(None),
            audit_override: Mutex::new(None),
            substitute_retention_receipt: AtomicBool::new(false),
            fail_reclamation_after_write: AtomicBool::new(false),
            omit_request_admission: AtomicBool::new(false),
            omit_application_admission: AtomicBool::new(false),
            substitute_application_receipt: AtomicBool::new(false),
            fail_application_after_write: AtomicBool::new(false),
            request_expiry_calls: AtomicUsize::new(0),
            application_expiry_calls: AtomicUsize::new(0),
            application_readback: Mutex::new(None),
        }
    }

    fn unexpected_sync<T>(&self) -> T {
        self.synchronous_calls.fetch_add(1, Ordering::SeqCst);
        panic!("a control RPC called a synchronous store fallback");
    }

    fn before_request_write(&self) {
        let hook = self.before_request_write.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn after_write(&self) {
        let hook = self.after_write.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn assert_async_only(&self) {
        assert_eq!(self.synchronous_calls.load(Ordering::SeqCst), 0);
    }
}

impl FinalTaskStore for AsyncControlStore {
    fn get_task_snapshot_with_cx<'a>(
        &'a self,
        cx: &'a Cx,
        task_id: &'a FinalTaskId,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        Box::pin(async move {
            if let Some(snapshot) = self.application_readback.lock().unwrap().take() {
                return Ok(Some(snapshot));
            }
            let ctx = McpContext::new(cx.clone(), 0);
            self.get_task_snapshot_with_context(&ctx, task_id).await
        })
    }

    fn get_task_access_metadata_with_cx<'a>(
        &'a self,
        cx: &'a Cx,
        task_id: &'a FinalTaskId,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskAccessMetadata>> {
        Box::pin(async move {
            let ctx = McpContext::new(cx.clone(), 0);
            self.get_task_access_metadata_with_context(&ctx, task_id)
                .await
        })
    }

    fn expire_task_execution_if_current_with_cx<'a>(
        &'a self,
        _cx: &'a Cx,
        expected: &'a FinalTaskSnapshot,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.application_expiry_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { self.inner.expire_task_execution_if_current(expected) })
    }

    fn replace_task_and_append_input_for_application_with_context<'a>(
        &'a self,
        admission: FinalTaskApplicationControlAdmission<'a>,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
        input_responses: FinalTaskInputResponses,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.update_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.write_gate.wait().await;
            if self.omit_application_admission.load(Ordering::SeqCst) {
                return Ok(Some(admission.expected().clone()));
            }
            admission.checkpoint_before_write()?;
            let committed = self.inner.replace_task_and_append_input_if_current(
                admission.expected(),
                task,
                notification,
                input_responses,
            )?;
            if committed.is_some() {
                self.committed_writes.fetch_add(1, Ordering::SeqCst);
                self.after_write();
            }
            self.application_receipt_gate.wait().await;
            if self.fail_application_after_write.load(Ordering::SeqCst) {
                return Err(McpError::internal_error(
                    "test backend lost its commit acknowledgement",
                ));
            }
            if self.cancel_write_with_error.load(Ordering::SeqCst) {
                return Err(McpError::request_cancelled());
            }
            Ok(committed.map(|snapshot| {
                if self.substitute_application_receipt.load(Ordering::SeqCst) {
                    snapshot.with_authenticated_principal(Some(Sha256Digest::from_bytes([98; 32])))
                } else {
                    snapshot
                }
            }))
        })
    }

    fn request_cancellation_and_clear_input_for_application_with_context<'a>(
        &'a self,
        admission: FinalTaskApplicationControlAdmission<'a>,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.cancel_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.write_gate.wait().await;
            if self.omit_application_admission.load(Ordering::SeqCst) {
                return Ok(Some(admission.expected().clone()));
            }
            admission.checkpoint_before_write()?;
            if self.lie_about_cancellation.load(Ordering::SeqCst) {
                return Ok(Some(admission.expected().clone()));
            }
            let committed = self.inner.request_cancellation_and_clear_input_if_current(
                admission.expected(),
                task,
                notification,
            )?;
            if committed.is_some() {
                self.committed_writes.fetch_add(1, Ordering::SeqCst);
                self.after_write();
            }
            self.application_receipt_gate.wait().await;
            if self.fail_application_after_write.load(Ordering::SeqCst) {
                return Err(McpError::internal_error(
                    "test backend lost its commit acknowledgement",
                ));
            }
            Ok(committed.map(|snapshot| {
                if self.substitute_application_receipt.load(Ordering::SeqCst) {
                    snapshot.with_authenticated_principal(Some(Sha256Digest::from_bytes([98; 32])))
                } else {
                    snapshot
                }
            }))
        })
    }

    fn is_cancellation_requested_with_cx<'a>(
        &'a self,
        _cx: &'a Cx,
        task_id: &'a FinalTaskId,
    ) -> FinalTaskStoreFuture<'a, bool> {
        self.intent_reads.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.application_intent_gate.wait().await;
            let hook = self.before_intent_read.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            self.inner.is_cancellation_requested(task_id)
        })
    }

    fn retention_administration_policy(&self) -> McpResult<TaskRetentionPolicy> {
        self.inner.retention_administration_policy()
    }

    fn reclaim_terminal_task_with_context<'a>(
        &'a self,
        admission: FinalTaskRetentionAdmission<'a>,
    ) -> FinalTaskStoreFuture<'a, TaskRetentionReclamation> {
        self.retention_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.write_gate.wait().await;
            assert!(Cx::current().is_some(), "retention polls retain the caller");
            admission.checkpoint_before_write()?;
            let outcome = self.inner.reclaim_terminal_task_if_current(
                admission.context().cx(),
                admission.task_id(),
                admission.generation(),
                admission.reason(),
            )?;
            if matches!(&outcome, TaskRetentionReclamation::Reclaimed(_)) {
                self.committed_writes.fetch_add(1, Ordering::SeqCst);
                self.after_write();
            }
            self.retention_receipt_gate.wait().await;
            if self.fail_reclamation_after_write.load(Ordering::SeqCst) {
                return Err(McpError::request_cancelled());
            }
            if self.substitute_retention_receipt.load(Ordering::SeqCst) {
                return Ok(TaskRetentionReclamation::Reclaimed(
                    TaskRetentionReceipt::new(
                        1,
                        &FinalTaskId::parse("unrelated-retained-task").unwrap(),
                        admission.generation(),
                        admission.reason(),
                        0,
                    )?,
                ));
            }
            Ok(outcome)
        })
    }

    fn task_retention_audit_with_context<'a>(
        &'a self,
        ctx: &'a McpContext,
        after: Option<u64>,
        limit: usize,
    ) -> FinalTaskStoreFuture<'a, TaskRetentionAuditPage> {
        self.audit_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.audit_gate.wait().await;
            assert!(Cx::current().is_some(), "audit polls retain the caller");
            if let Some(page) = self.audit_override.lock().unwrap().take() {
                return Ok(page);
            }
            self.inner.task_retention_audit(ctx.cx(), after, limit)
        })
    }

    fn reclaim_terminal_task_if_current(
        &self,
        _cx: &Cx,
        _task_id: &FinalTaskId,
        _generation: u64,
        _reason: TaskRetentionReason,
    ) -> McpResult<TaskRetentionReclamation> {
        self.unexpected_sync()
    }

    fn task_retention_audit(
        &self,
        _cx: &Cx,
        _after: Option<u64>,
        _limit: usize,
    ) -> McpResult<TaskRetentionAuditPage> {
        self.unexpected_sync()
    }

    fn get_task_access_metadata_with_context<'a>(
        &'a self,
        _ctx: &'a McpContext,
        task_id: &'a FinalTaskId,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskAccessMetadata>> {
        self.metadata_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.metadata_gate.wait().await;
            assert!(
                Cx::current().is_some(),
                "provider polls keep caller context"
            );
            self.inner.get_task_access_metadata(task_id)
        })
    }

    fn get_task_snapshot_with_context<'a>(
        &'a self,
        _ctx: &'a McpContext,
        task_id: &'a FinalTaskId,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.payload_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.payload_gate.wait().await;
            let snapshot = self.inner.get_task_snapshot(task_id)?;
            Ok(snapshot.map(|mut snapshot| {
                if self.change_principal.load(Ordering::SeqCst) {
                    snapshot = snapshot
                        .with_authenticated_principal(Some(Sha256Digest::from_bytes([99; 32])));
                }
                if self.strip_operation.load(Ordering::SeqCst) {
                    snapshot = snapshot.with_original_operation(None);
                }
                snapshot
            }))
        })
    }

    fn expire_task_execution_if_current_with_context<'a>(
        &'a self,
        _ctx: &'a McpContext,
        expected: &'a FinalTaskSnapshot,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.request_expiry_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { self.inner.expire_task_execution_if_current(expected) })
    }

    fn replace_task_and_append_input_if_current_with_context<'a>(
        &'a self,
        admission: FinalTaskRequestControlAdmission<'a>,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
        input_responses: FinalTaskInputResponses,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.update_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.request_prewrite_gate.wait().await;
            self.before_request_write();
            if self.omit_request_admission.load(Ordering::SeqCst) {
                return Ok(Some(admission.expected().clone()));
            }
            admission.checkpoint_before_write()?;
            let ctx = admission.context();
            let expected = admission.expected();
            if self.wait_for_request_cancellation.load(Ordering::SeqCst) {
                ctx.request_cancelled().await;
                self.request_cancellation_observed
                    .store(true, Ordering::SeqCst);
                return Err(McpError::request_cancelled());
            }
            self.write_gate.wait().await;
            self.request_cancellation_observed
                .store(ctx.ensure_live().is_err(), Ordering::SeqCst);
            if self.cancel_write_with_error.load(Ordering::SeqCst) {
                self.after_write();
                return Err(McpError::request_cancelled());
            }
            let committed = self.inner.replace_task_and_append_input_if_current(
                expected,
                task,
                notification,
                input_responses,
            )?;
            if committed.is_some() {
                self.committed_writes.fetch_add(1, Ordering::SeqCst);
                self.after_write();
            }
            Ok(committed)
        })
    }

    fn request_cancellation_and_clear_input_if_current_with_context<'a>(
        &'a self,
        admission: FinalTaskRequestControlAdmission<'a>,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> FinalTaskStoreFuture<'a, Option<FinalTaskSnapshot>> {
        self.cancel_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.request_prewrite_gate.wait().await;
            self.before_request_write();
            if self.omit_request_admission.load(Ordering::SeqCst) {
                return Ok(Some(admission.expected().clone()));
            }
            admission.checkpoint_before_write()?;
            let ctx = admission.context();
            let expected = admission.expected();
            self.write_gate.wait().await;
            self.request_cancellation_observed
                .store(ctx.ensure_live().is_err(), Ordering::SeqCst);
            if self.lie_about_cancellation.load(Ordering::SeqCst) {
                self.after_write();
                return Ok(Some(expected.clone()));
            }
            let committed = self.inner.request_cancellation_and_clear_input_if_current(
                expected,
                task,
                notification,
            )?;
            if committed.is_some() {
                self.committed_writes.fetch_add(1, Ordering::SeqCst);
                self.after_write();
            }
            Ok(committed)
        })
    }

    fn is_cancellation_requested_with_context<'a>(
        &'a self,
        _ctx: &'a McpContext,
        task_id: &'a FinalTaskId,
    ) -> FinalTaskStoreFuture<'a, bool> {
        self.intent_reads.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let hook = self.before_intent_read.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            self.inner.is_cancellation_requested(task_id)
        })
    }

    fn create_task(
        &self,
        _task: FinalTask,
        _notification: FinalTaskStatusNotification,
    ) -> McpResult<()> {
        self.unexpected_sync()
    }

    fn get_task_access_metadata(
        &self,
        _task_id: &FinalTaskId,
    ) -> McpResult<Option<FinalTaskAccessMetadata>> {
        self.unexpected_sync()
    }

    fn get_task(&self, _task_id: &FinalTaskId) -> McpResult<Option<FinalTask>> {
        self.unexpected_sync()
    }

    fn get_task_snapshot(&self, _task_id: &FinalTaskId) -> McpResult<Option<FinalTaskSnapshot>> {
        self.unexpected_sync()
    }

    fn replace_task(
        &self,
        _task: FinalTask,
        _notification: FinalTaskStatusNotification,
    ) -> McpResult<()> {
        self.unexpected_sync()
    }

    fn replace_task_if_current(
        &self,
        _expected: &FinalTaskSnapshot,
        _task: FinalTask,
        _notification: FinalTaskStatusNotification,
    ) -> McpResult<bool> {
        self.unexpected_sync()
    }

    fn replace_task_and_append_input_if_current(
        &self,
        _expected: &FinalTaskSnapshot,
        _task: FinalTask,
        _notification: FinalTaskStatusNotification,
        _input_responses: FinalTaskInputResponses,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.unexpected_sync()
    }

    fn expire_task_execution_if_current(
        &self,
        _expected: &FinalTaskSnapshot,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.unexpected_sync()
    }

    fn request_cancellation_and_clear_input_if_current(
        &self,
        _expected: &FinalTaskSnapshot,
        _task: FinalTask,
        _notification: FinalTaskStatusNotification,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.unexpected_sync()
    }

    fn request_cancellation(&self, _task_id: &FinalTaskId) -> McpResult<()> {
        self.unexpected_sync()
    }

    fn request_cancellation_if_current(&self, _expected: &FinalTaskSnapshot) -> McpResult<bool> {
        self.unexpected_sync()
    }

    fn is_cancellation_requested(&self, _task_id: &FinalTaskId) -> McpResult<bool> {
        self.unexpected_sync()
    }

    fn retention_clock_now(&self) -> Instant {
        self.unexpected_sync()
    }

    fn task_retention_deadline_if_current(
        &self,
        _task_id: &FinalTaskId,
        _generation: u64,
    ) -> McpResult<Option<FinalTaskRetentionDeadline>> {
        self.unexpected_sync()
    }
}

struct AllowAccess;

impl TaskAccessAuthorizer for AllowAccess {
    fn authorize(
        &self,
        _ctx: &McpContext,
        _action: TaskAccessAction,
        _original: &FinalTaskOperation,
    ) -> McpResult<()> {
        Ok(())
    }
}

struct Fixture {
    store: Arc<AsyncControlStore>,
    runtime: FinalTaskRuntime,
    ctx: McpContext,
    task_id: FinalTaskId,
    notifications: Arc<AtomicUsize>,
    _registration: Arc<()>,
}

impl Fixture {
    fn new(waiting_for_input: bool) -> Self {
        Self::with_store(waiting_for_input, Arc::new(AsyncControlStore::new()))
    }

    fn with_store(waiting_for_input: bool, store: Arc<AsyncControlStore>) -> Self {
        let ctx = McpContext::with_state(Cx::for_testing(), 1, fastmcp_core::SessionState::new())
            .with_auth(
                fastmcp_core::AuthContext::with_subject("async-task-owner")
                    .with_session_owner(Sha256Digest::from_bytes([17; 32])),
            );
        let registration = Arc::new(());
        let timestamp = FinalTaskTimestamp::parse("2026-07-28T12:00:00.000Z").unwrap();
        let task_id = FinalTaskId::parse("async-control-task").unwrap();
        let task = FinalTask::Working(FinalTaskBase {
            task_id: task_id.clone(),
            status: FinalTaskStatus::Working,
            status_message: None,
            created_at: timestamp.clone(),
            last_updated_at: timestamp,
            ttl_ms: Some(final_task_duration(60_000).unwrap()),
            poll_interval_ms: None,
        });
        let snapshot = store
            .inner
            .create_task_with_operation(
                task.clone(),
                final_task_notification(&task),
                FinalTaskWorkDescriptor::new(serde_json::json!({"handler":"async-control"}))
                    .unwrap(),
                task_request_principal(&ctx).unwrap(),
                FinalTaskOperation::for_tool("async-control", &registration).unwrap(),
            )
            .unwrap();
        if waiting_for_input {
            let awaiting = FinalTask::InputRequired {
                base: transition_final_task_base(
                    snapshot.task().base().clone(),
                    FinalTaskStatus::InputRequired,
                    None,
                )
                .unwrap(),
                input_requests: serde_json::from_value(
                    serde_json::json!({"roots":{"method":"roots/list"}}),
                )
                .unwrap(),
            };
            store
                .inner
                .replace_task_and_clear_input_if_current(
                    &snapshot,
                    awaiting.clone(),
                    final_task_notification(&awaiting),
                )
                .unwrap()
                .expect("input fixture commits");
        }
        let notifications = Arc::new(AtomicUsize::new(0));
        let observer_count = Arc::clone(&notifications);
        let runtime = FinalTaskRuntime::new(
            store.clone(),
            FinalTaskRuntimeConfig::new(60_000, None).unwrap(),
            Arc::new(move |_| {
                observer_count.fetch_add(1, Ordering::SeqCst);
            }),
        );
        runtime
            .install_access_authorizer(Arc::new(AllowAccess))
            .unwrap();
        Self {
            store,
            runtime,
            ctx,
            task_id,
            notifications,
            _registration: registration,
        }
    }

    fn snapshot(&self) -> FinalTaskSnapshot {
        self.store
            .inner
            .get_task_snapshot(&self.task_id)
            .unwrap()
            .unwrap()
    }

    fn elect_worker(&self) -> (FinalTaskSnapshot, u64) {
        let snapshot = self.snapshot();
        assert!(
            self.store
                .inner
                .take_initial_work_handoff_for_owner_if_current(&snapshot, "async-worker")
                .unwrap()
                .is_some()
        );
        let fence = self
            .store
            .inner
            .begin_handoff_dispatch_for_owner_if_current(
                &self.task_id,
                snapshot.generation(),
                "async-worker",
            )
            .unwrap()
            .expect("test worker is elected");
        (snapshot, fence)
    }

    fn assert_accepted_roots(&self) {
        let snapshot = self.snapshot();
        assert!(matches!(snapshot.task(), FinalTask::Working(_)));
        let claim = self
            .store
            .inner
            .take_input_handoff_for_owner_if_current(&snapshot, "input-consumer")
            .unwrap()
            .expect("accepted input remains available to the caller-owned worker");
        assert_eq!(
            serde_json::to_value(&claim.input_responses).unwrap(),
            serde_json::json!({"roots":{"roots":[]}})
        );
    }
}

fn roots_response() -> FinalTaskInputResponses {
    serde_json::from_value(serde_json::json!({"roots":{"roots":[]}})).unwrap()
}

fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn ready<T>(result: Poll<McpResult<T>>) -> McpResult<T> {
    match result {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("released control operation unexpectedly remained pending"),
    }
}

struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn request_control<'a>(
    fixture: &'a Fixture,
    responses: &'a FinalTaskInputResponses,
    cancel: bool,
) -> Pin<Box<dyn Future<Output = McpResult<()>> + Send + 'a>> {
    Box::pin(async move {
        if cancel {
            fixture
                .runtime
                .cancel_task_for_request_with_cx(&fixture.ctx, &fixture.task_id)
                .await
                .map(|_| ())
        } else {
            fixture
                .runtime
                .update_task_for_request_with_cx(&fixture.ctx, &fixture.task_id, responses)
                .await
                .map(|_| ())
        }
    })
}

#[test]
fn async_request_controls_reject_exhausted_shared_quota_before_write() {
    for cancel in [false, true] {
        let fixture = Fixture::new(true);
        let sibling = McpContext::new(fixture.ctx.cx().clone(), 3);
        let before = fixture.snapshot();
        let retained = fixture.store.inner.retained_payload_bytes();
        fixture.store.request_prewrite_gate.close();
        let responses = roots_response();
        let mut operation = request_control(&fixture, &responses, cancel);
        assert!(poll_once(operation.as_mut()).is_pending());
        let expiry_calls = fixture.store.request_expiry_calls.load(Ordering::SeqCst);
        let tightened = fixture
            .ctx
            .clone()
            .with_budget_ceiling(asupersync::Budget::new().with_poll_quota(0));
        fixture.store.request_prewrite_gate.release();
        let error = ready(poll_once(operation.as_mut())).unwrap_err();
        assert_eq!(error.code, McpError::request_cancelled().code);
        assert!(!error.message.contains("may have committed"));
        assert_eq!(tightened.budget().poll_quota, 0);
        assert!(!fixture.ctx.cx().is_cancel_requested());
        assert!(sibling.checkpoint().is_ok());
        assert_eq!(fixture.snapshot().generation(), before.generation());
        assert!(final_tasks_match_exactly(fixture.snapshot().task(), before.task()).unwrap());
        assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
        assert!(
            !fixture
                .store
                .inner
                .is_cancellation_requested(&fixture.task_id)
                .unwrap()
        );
        assert_eq!(
            fixture.store.request_expiry_calls.load(Ordering::SeqCst),
            expiry_calls
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_request_controls_cancel_silent_prewrite_waits_without_mutation() {
    for cancel in [false, true] {
        for cancel_caller in [false, true] {
            let fixture = Fixture::new(true);
            let before = fixture.snapshot();
            let retained = fixture.store.inner.retained_payload_bytes();
            fixture.store.request_prewrite_gate.close();
            let responses = roots_response();
            let mut operation = request_control(&fixture, &responses, cancel);
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut poll = Context::from_waker(&waker);
            assert!(operation.as_mut().poll(&mut poll).is_pending());
            let expiry_calls = fixture.store.request_expiry_calls.load(Ordering::SeqCst);
            if cancel_caller {
                fixture
                    .ctx
                    .cx()
                    .cancel_with(asupersync::types::CancelKind::User, None);
            } else {
                assert!(fixture.ctx.request_cancellation().cancel());
            }
            assert!(wakes.0.load(Ordering::SeqCst) > 0);
            let error = ready(operation.as_mut().poll(&mut poll)).unwrap_err();
            assert_eq!(error.code, McpError::request_cancelled().code);
            assert!(!error.message.contains("may have committed"));
            assert!(
                !fixture
                    .store
                    .request_prewrite_gate
                    .open
                    .load(Ordering::SeqCst)
            );
            assert_eq!(fixture.snapshot().generation(), before.generation());
            assert!(final_tasks_match_exactly(fixture.snapshot().task(), before.task()).unwrap());
            assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
            assert!(
                !fixture
                    .store
                    .inner
                    .is_cancellation_requested(&fixture.task_id)
                    .unwrap()
            );
            assert_eq!(
                fixture.store.request_expiry_calls.load(Ordering::SeqCst),
                expiry_calls
            );
            assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
            fixture.store.assert_async_only();
        }
    }
}

#[test]
fn async_request_controls_revalidate_authority_at_the_first_write() {
    for cancel in [false, true] {
        for revoke in [false, true] {
            for revoke_in_provider in [false, true] {
                let fixture = Fixture::new(true);
                let before = fixture.snapshot();
                let retained = fixture.store.inner.retained_payload_bytes();
                fixture.store.request_prewrite_gate.close();
                if revoke_in_provider {
                    let ctx = fixture.ctx.clone();
                    *fixture.store.before_request_write.lock().unwrap() =
                        Some(Box::new(move || {
                            if revoke {
                                assert!(ctx.disable_tool("async-control"));
                            }
                        }));
                }
                let responses = roots_response();
                let mut operation = request_control(&fixture, &responses, cancel);
                assert!(poll_once(operation.as_mut()).is_pending());
                let expiry_calls = fixture.store.request_expiry_calls.load(Ordering::SeqCst);
                if revoke && !revoke_in_provider {
                    assert!(fixture.ctx.disable_tool("async-control"));
                }
                fixture.store.request_prewrite_gate.release();
                let result = ready(poll_once(operation.as_mut()));
                if revoke {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, McpError::invalid_params("Task not found").code);
                    assert!(!error.message.contains("may have committed"));
                    assert_eq!(fixture.snapshot().generation(), before.generation());
                    assert!(
                        final_tasks_match_exactly(fixture.snapshot().task(), before.task())
                            .unwrap()
                    );
                    assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
                    assert!(
                        !fixture
                            .store
                            .inner
                            .is_cancellation_requested(&fixture.task_id)
                            .unwrap()
                    );
                    assert_eq!(
                        fixture.store.request_expiry_calls.load(Ordering::SeqCst),
                        expiry_calls
                    );
                    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
                    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
                } else {
                    result.expect("unchanged authority admits the exact pending control");
                    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
                    assert!(fixture.snapshot().generation() > before.generation());
                    if cancel {
                        assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
                    } else {
                        fixture.assert_accepted_roots();
                    }
                }
                fixture.store.assert_async_only();
            }
        }
    }
}

#[test]
fn async_request_controls_reject_receipts_without_write_admission() {
    for cancel in [false, true] {
        let fixture = Fixture::new(true);
        let before = fixture.snapshot();
        let retained = fixture.store.inner.retained_payload_bytes();
        fixture.store.request_prewrite_gate.close();
        fixture
            .store
            .omit_request_admission
            .store(true, Ordering::SeqCst);
        let responses = roots_response();
        let mut operation = request_control(&fixture, &responses, cancel);
        assert!(poll_once(operation.as_mut()).is_pending());
        let expiry_calls = fixture.store.request_expiry_calls.load(Ordering::SeqCst);
        fixture.store.request_prewrite_gate.release();
        let error = ready(poll_once(operation.as_mut())).unwrap_err();
        assert_eq!(error.code, McpError::internal_error("").code);
        assert!(error.message.contains("without admitting the write"));
        assert!(fixture.ctx.ensure_live().is_ok());
        assert_eq!(fixture.snapshot().generation(), before.generation());
        assert!(final_tasks_match_exactly(fixture.snapshot().task(), before.task()).unwrap());
        assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
        assert!(
            !fixture
                .store
                .inner
                .is_cancellation_requested(&fixture.task_id)
                .unwrap()
        );
        assert_eq!(
            fixture.store.request_expiry_calls.load(Ordering::SeqCst),
            expiry_calls
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_request_control_deadline_releases_silent_prewrite_without_mutation() {
    for cancel in [false, true] {
        let (host, clock_caller, clock, timer) = virtual_deadline_caller();
        let caller = host.request_cx_with_budget(
            Budget::INFINITE.with_deadline(clock_caller.now().saturating_add_nanos(1_000_000_000)),
        );
        let mut fixture = Fixture::new(true);
        fixture.ctx = fixture.ctx.clone().with_request_cx(caller.clone());
        let before = fixture.snapshot();
        let retained = fixture.store.inner.retained_payload_bytes();
        fixture.store.request_prewrite_gate.close();
        let responses = roots_response();
        let mut pending = request_control(&fixture, &responses, cancel);
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut poll = Context::from_waker(&waker);
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        let expiry_calls = fixture.store.request_expiry_calls.load(Ordering::SeqCst);
        assert_eq!(timer.pending_count(), 1);
        let before_deadline = wakes.0.load(Ordering::SeqCst);
        assert_eq!(
            advance_virtual_deadline(&host, &clock, &timer, 1_000_000_000),
            1
        );
        assert!(wakes.0.load(Ordering::SeqCst) > before_deadline);
        let error = ready(pending.as_mut().poll(&mut poll)).unwrap_err();
        assert_eq!(error.code, McpError::request_cancelled().code);
        assert!(!error.message.contains("may have committed"));
        assert!(!caller.is_cancel_requested());
        assert!(
            !fixture
                .store
                .request_prewrite_gate
                .open
                .load(Ordering::SeqCst)
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
        assert_eq!(fixture.snapshot().generation(), before.generation());
        assert!(final_tasks_match_exactly(fixture.snapshot().task(), before.task()).unwrap());
        assert!(
            !fixture
                .store
                .inner
                .is_cancellation_requested(&fixture.task_id)
                .unwrap()
        );
        assert_eq!(
            fixture.store.request_expiry_calls.load(Ordering::SeqCst),
            expiry_calls
        );
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        assert_eq!(timer.pending_count(), 0);
        fixture.store.assert_async_only();
        drop(pending);
        drop(fixture);
        drop(caller);
        drop(clock_caller);
        assert!(host.shutdown_timeout(StdDuration::from_secs(1)));
    }
}

#[test]
fn async_control_get_suspends_and_resumes_without_synchronous_store_reads() {
    let fixture = Fixture::new(true);
    fixture.store.metadata_gate.close();
    let mut request = std::pin::pin!(fixture.runtime.task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        TaskAccessAction::Get,
    ));
    assert!(poll_once(request.as_mut()).is_pending());
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
    fixture.store.metadata_gate.release();
    let snapshot = ready(poll_once(request.as_mut())).unwrap();
    assert!(matches!(snapshot.task(), FinalTask::InputRequired { .. }));
    assert_eq!(fixture.store.metadata_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_cancelled_metadata_read_never_loads_payload_or_accepts_input() {
    let fixture = Fixture::new(true);
    let original_generation = fixture.snapshot().generation();
    fixture.store.metadata_gate.close();
    let responses = roots_response();
    let mut request = std::pin::pin!(fixture.runtime.update_task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        &responses,
    ));
    assert!(poll_once(request.as_mut()).is_pending());
    fixture.ctx.request_cancellation().cancel();
    fixture.store.metadata_gate.release();
    let error = ready(poll_once(request.as_mut())).err().unwrap();
    assert_eq!(error.code, McpError::request_cancelled().code);
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.update_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.snapshot().generation(), original_generation);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_request_cancellation_wakes_a_parked_read_without_provider_progress() {
    let fixture = Fixture::new(true);
    fixture.store.metadata_gate.close();
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut poll = Context::from_waker(&waker);
    let mut request = std::pin::pin!(fixture.runtime.task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        TaskAccessAction::Get,
    ));
    assert!(request.as_mut().poll(&mut poll).is_pending());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    assert!(fixture.ctx.request_cancellation().cancel());
    assert!(
        wakes.0.load(Ordering::SeqCst) > 0,
        "cancellation must wake the executor before any provider release or repoll"
    );
    let error = ready(request.as_mut().poll(&mut poll)).err().unwrap();
    assert_eq!(error.code, McpError::request_cancelled().code);
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
    let wakes_after_completion = wakes.0.load(Ordering::SeqCst);
    fixture.store.metadata_gate.release();
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        wakes_after_completion,
        "a late provider wake cannot retain the completed caller"
    );
    fixture.store.assert_async_only();
}

#[test]
fn async_control_changed_principal_or_operation_after_pending_payload_is_rejected() {
    for change_principal in [true, false] {
        let fixture = Fixture::new(true);
        let original_generation = fixture.snapshot().generation();
        fixture.store.payload_gate.close();
        let responses = roots_response();
        let mut request = std::pin::pin!(fixture.runtime.update_task_for_request_with_cx(
            &fixture.ctx,
            &fixture.task_id,
            &responses,
        ));
        assert!(poll_once(request.as_mut()).is_pending());
        if change_principal {
            fixture.store.change_principal.store(true, Ordering::SeqCst);
        } else {
            fixture.store.strip_operation.store(true, Ordering::SeqCst);
        }
        fixture.store.payload_gate.release();
        let error = ready(poll_once(request.as_mut())).err().unwrap();
        assert_eq!(error.code, McpError::invalid_params("Task not found").code);
        assert_eq!(fixture.store.update_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.snapshot().generation(), original_generation);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_control_hidden_operation_cannot_resume_a_pending_payload_read() {
    let fixture = Fixture::new(true);
    fixture.store.payload_gate.close();
    let mut request = std::pin::pin!(fixture.runtime.task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        TaskAccessAction::Get,
    ));
    assert!(poll_once(request.as_mut()).is_pending());
    assert!(fixture.ctx.disable_tool("async-control"));
    fixture.store.payload_gate.release();
    let error = ready(poll_once(request.as_mut())).err().unwrap();
    assert_eq!(error.code, McpError::invalid_params("Task not found").code);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_update_preserves_commit_after_caller_cancels_while_write_is_pending() {
    let fixture = Fixture::new(true);
    fixture.store.write_gate.close();
    let responses = roots_response();
    let mut request = std::pin::pin!(fixture.runtime.update_task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        &responses,
    ));
    assert!(poll_once(request.as_mut()).is_pending());
    assert_eq!(fixture.store.update_calls.load(Ordering::SeqCst), 1);
    fixture.ctx.request_cancellation().cancel();
    fixture.store.write_gate.release();
    ready(poll_once(request.as_mut())).expect("the exact accepted input receipt wins cancellation");
    assert!(
        fixture
            .store
            .request_cancellation_observed
            .load(Ordering::SeqCst)
    );
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
    fixture.assert_accepted_roots();
    fixture.store.assert_async_only();
}

#[test]
fn async_control_cancel_preserves_mutation_but_reports_unverifiable_outcome_after_caller_ends() {
    let fixture = Fixture::new(false);
    fixture.store.write_gate.close();
    let mut request = std::pin::pin!(
        fixture
            .runtime
            .cancel_task_for_request_with_cx(&fixture.ctx, &fixture.task_id)
    );
    assert!(poll_once(request.as_mut()).is_pending());
    fixture.ctx.request_cancellation().cancel();
    fixture.store.write_gate.release();
    let error = ready(poll_once(request.as_mut())).err().unwrap();
    assert_eq!(error.code, McpError::internal_error("").code);
    assert!(error.message.contains("may have committed"));
    assert!(
        error
            .message
            .contains("Reconcile Task state before retrying")
    );
    assert!(
        fixture
            .store
            .request_cancellation_observed
            .load(Ordering::SeqCst)
    );
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.store.cancel_calls.load(Ordering::SeqCst), 1);
    assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
    fixture.store.assert_async_only();
}

#[test]
fn async_control_fabricated_cancel_receipt_cannot_use_caller_cancellation_to_skip_verification() {
    for end_caller in [false, true] {
        let fixture = Fixture::new(false);
        let original_generation = fixture.snapshot().generation();
        fixture
            .store
            .lie_about_cancellation
            .store(true, Ordering::SeqCst);
        if end_caller {
            let cancellation = fixture.ctx.request_cancellation();
            *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
                cancellation.cancel();
            }));
        }
        let mut request = std::pin::pin!(
            fixture
                .runtime
                .cancel_task_for_request_with_cx(&fixture.ctx, &fixture.task_id)
        );
        let error = ready(poll_once(request.as_mut())).err().unwrap();
        assert_eq!(error.code, McpError::internal_error("").code);
        if end_caller {
            assert!(error.message.contains("may have committed"));
        } else {
            assert!(error.message.contains("did not retain"));
        }
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.snapshot().generation(), original_generation);
        assert!(
            !fixture
                .store
                .inner
                .is_cancellation_requested(&fixture.task_id)
                .unwrap()
        );
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_control_provider_cancellation_after_write_admission_is_an_unknown_outcome() {
    let fixture = Fixture::new(true);
    fixture
        .store
        .cancel_write_with_error
        .store(true, Ordering::SeqCst);
    let cancellation = fixture.ctx.request_cancellation();
    *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
        cancellation.cancel();
    }));
    let responses = roots_response();
    let mut request = std::pin::pin!(fixture.runtime.update_task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        &responses,
    ));
    let error = ready(poll_once(request.as_mut())).err().unwrap();
    assert_eq!(error.code, McpError::internal_error("").code);
    assert!(
        error
            .message
            .contains("Task input update may have committed")
    );
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_write_provider_receives_request_cancellation_and_wakes_to_settle() {
    let fixture = Fixture::new(true);
    fixture
        .store
        .wait_for_request_cancellation
        .store(true, Ordering::SeqCst);
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut poll = Context::from_waker(&waker);
    let responses = roots_response();
    let mut request = std::pin::pin!(fixture.runtime.update_task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        &responses,
    ));
    assert!(request.as_mut().poll(&mut poll).is_pending());
    assert_eq!(fixture.store.update_calls.load(Ordering::SeqCst), 1);
    assert!(fixture.ctx.request_cancellation().cancel());
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    let error = ready(request.as_mut().poll(&mut poll)).err().unwrap();
    assert_eq!(error.code, McpError::internal_error("").code);
    assert!(error.message.contains("may have committed"));
    assert!(
        fixture
            .store
            .request_cancellation_observed
            .load(Ordering::SeqCst)
    );
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_elected_worker_cancellation_retains_and_verifies_intent() {
    let fixture = Fixture::new(false);
    fixture.elect_worker();
    let mut request = std::pin::pin!(
        fixture
            .runtime
            .cancel_task_for_request_with_cx(&fixture.ctx, &fixture.task_id)
    );
    ready(poll_once(request.as_mut())).expect("cooperative cancellation is retained");
    assert!(matches!(fixture.snapshot().task(), FinalTask::Working(_)));
    assert!(
        fixture
            .store
            .inner
            .is_cancellation_requested(&fixture.task_id)
            .unwrap()
    );
    assert_eq!(fixture.store.intent_reads.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_worker_consuming_intent_before_readback_keeps_cancellation_accepted() {
    let fixture = Fixture::new(false);
    let (expected, fence) = fixture.elect_worker();
    let store = Arc::clone(&fixture.store);
    *fixture.store.before_intent_read.lock().unwrap() = Some(Box::new(move || {
        let cancelled = FinalTask::Cancelled(
            transition_terminal_final_task_base(
                expected.task().base().clone(),
                FinalTaskStatus::Cancelled,
                Some("worker acknowledged cancellation".to_owned()),
            )
            .unwrap(),
        );
        store
            .inner
            .replace_task_and_clear_input_for_handoff_if_current(
                &expected,
                "async-worker",
                fence,
                true,
                cancelled.clone(),
                final_task_notification(&cancelled),
            )
            .unwrap()
            .expect("the elected worker consumes intent with its terminal commit");
    }));
    let mut request = std::pin::pin!(
        fixture
            .runtime
            .cancel_task_for_request_with_cx(&fixture.ctx, &fixture.task_id)
    );
    ready(poll_once(request.as_mut())).expect("a newer terminal cancellation proves acceptance");
    assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
    assert!(
        !fixture
            .store
            .inner
            .is_cancellation_requested(&fixture.task_id)
            .unwrap()
    );
    assert_eq!(fixture.store.intent_reads.load(Ordering::SeqCst), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_control_notification_fence_does_not_retain_a_dropped_observer_while_pending() {
    let fixture = Fixture::new(true);
    let store = Arc::clone(&fixture.store);
    let applications = Arc::new(AtomicUsize::new(0));
    let application_count = Arc::clone(&applications);
    let runtime = FinalTaskRuntime::new(
        fixture.store.clone(),
        FinalTaskRuntimeConfig::new(60_000, None).unwrap(),
        Arc::new(move |_| {
            application_count.fetch_add(1, Ordering::SeqCst);
            store.metadata_gate.close();
        }),
    );
    runtime
        .install_access_authorizer(Arc::new(AllowAccess))
        .unwrap();
    let deliveries = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&deliveries);
    let observer: OwnedTaskNotificationEmitter = Arc::new(move |_, _| {
        observed.fetch_add(1, Ordering::SeqCst);
    });
    let weak = Arc::downgrade(&observer);
    runtime
        .notification_emitters
        .lock()
        .unwrap()
        .push(weak.clone());
    let responses = roots_response();
    let mut request = std::pin::pin!(runtime.update_task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        &responses,
    ));
    assert!(poll_once(request.as_mut()).is_pending());
    assert_eq!(applications.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
    drop(observer);
    assert!(
        weak.upgrade().is_none(),
        "pending metadata must not retain the observer"
    );
    fixture.store.metadata_gate.release();
    ready(poll_once(request.as_mut())).unwrap();
    assert_eq!(deliveries.load(Ordering::SeqCst), 0);
    fixture.assert_accepted_roots();
    fixture.store.assert_async_only();
}

#[test]
fn async_control_update_and_terminal_cancel_publish_through_async_hooks() {
    let fixture = Fixture::new(true);
    let responses = roots_response();
    let mut update = std::pin::pin!(fixture.runtime.update_task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        &responses,
    ));
    ready(poll_once(update.as_mut())).unwrap();
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 1);
    let mut cancellation = std::pin::pin!(
        fixture
            .runtime
            .cancel_task_for_request_with_cx(&fixture.ctx, &fixture.task_id)
    );
    ready(poll_once(cancellation.as_mut())).unwrap();
    assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 2);
    fixture.store.assert_async_only();
}

fn application_control<'a>(
    fixture: &'a Fixture,
    responses: &'a FinalTaskInputResponses,
    cancel: bool,
) -> Pin<Box<dyn Future<Output = McpResult<()>> + Send + 'a>> {
    Box::pin(async move {
        if cancel {
            fixture
                .runtime
                .cancel_task_with_cx(fixture.ctx.cx(), &fixture.task_id)
                .await
                .map(|_| ())
        } else {
            fixture
                .runtime
                .update_task_with_cx(fixture.ctx.cx(), &fixture.task_id, responses)
                .await
                .map(|_| ())
        }
    })
}

#[test]
fn application_async_controls_preserve_protected_task_authority_and_publish() {
    let fixture = Fixture::new(true);
    let before = fixture.snapshot();
    let responses = roots_response();
    let mut update = std::pin::pin!(fixture.runtime.update_task_with_cx(
        fixture.ctx.cx(),
        &fixture.task_id,
        &responses,
    ));
    ready(poll_once(update.as_mut())).unwrap();
    let after = fixture.snapshot();
    assert!(matches!(after.task(), FinalTask::Working(_)));
    assert_eq!(
        after.authenticated_principal(),
        before.authenticated_principal()
    );
    assert_eq!(after.original_operation(), before.original_operation());
    assert_eq!(after.creation_generation(), before.creation_generation());
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 1);
    let mut cancel = std::pin::pin!(
        fixture
            .runtime
            .cancel_task_with_cx(fixture.ctx.cx(), &fixture.task_id)
    );
    ready(poll_once(cancel.as_mut())).unwrap();
    assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 2);
    fixture.store.assert_async_only();
}

#[test]
fn application_async_controls_cancel_silent_prewrite_waits_without_mutation() {
    for cancel in [false, true] {
        for wait_on_payload in [false, true] {
            let fixture = Fixture::new(true);
            let before = fixture.snapshot();
            if wait_on_payload {
                fixture.store.payload_gate.close();
            } else {
                fixture.store.write_gate.close();
            }
            let responses = roots_response();
            let mut operation = application_control(&fixture, &responses, cancel);
            let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut poll = Context::from_waker(&waker);
            assert!(operation.as_mut().poll(&mut poll).is_pending());
            fixture
                .ctx
                .cx()
                .cancel_with(asupersync::types::CancelKind::User, None);
            assert!(wakes.0.load(Ordering::SeqCst) > 0);
            let error = ready(operation.as_mut().poll(&mut poll)).unwrap_err();
            assert_eq!(error.code, McpError::request_cancelled().code);
            assert_eq!(fixture.snapshot().generation(), before.generation());
            assert!(final_tasks_match_exactly(fixture.snapshot().task(), before.task()).unwrap());
            assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
            fixture.store.assert_async_only();
        }
    }
}

#[test]
fn application_async_control_settles_the_original_admitted_receipt_after_cancellation() {
    for cancel in [false, true] {
        let fixture = Fixture::new(true);
        fixture.store.application_receipt_gate.close();
        let responses = roots_response();
        let mut operation = application_control(&fixture, &responses, cancel);
        assert!(poll_once(operation.as_mut()).is_pending());
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        fixture
            .ctx
            .cx()
            .cancel_with(asupersync::types::CancelKind::User, None);
        assert!(
            poll_once(operation.as_mut()).is_pending(),
            "admitted storage retains receipt custody"
        );
        fixture.store.application_receipt_gate.release();
        let result = ready(poll_once(operation.as_mut()));
        if cancel {
            let error = result.unwrap_err();
            assert_eq!(error.code, McpError::internal_error("").code);
            assert_eq!(
                error.data,
                Some(serde_json::json!({"reason":"TaskStateUnknown"}))
            );
            assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
        } else {
            result.expect("the exact committed input receipt survives cancellation");
            fixture.assert_accepted_roots();
        }
        assert_eq!(
            fixture.store.update_calls.load(Ordering::SeqCst),
            usize::from(!cancel)
        );
        assert_eq!(
            fixture.store.cancel_calls.load(Ordering::SeqCst),
            usize::from(cancel)
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn application_async_controls_reject_unadmitted_or_substituted_commit_receipts() {
    for cancel in [false, true] {
        for unadmitted in [false, true] {
            let fixture = Fixture::new(true);
            let before = fixture.snapshot();
            fixture
                .store
                .omit_application_admission
                .store(unadmitted, Ordering::SeqCst);
            fixture
                .store
                .substitute_application_receipt
                .store(!unadmitted, Ordering::SeqCst);
            let responses = roots_response();
            let mut operation = application_control(&fixture, &responses, cancel);
            let error = ready(poll_once(operation.as_mut())).unwrap_err();
            assert_eq!(error.code, McpError::internal_error("").code);
            assert_eq!(
                fixture.store.committed_writes.load(Ordering::SeqCst),
                usize::from(!unadmitted)
            );
            if unadmitted {
                assert!(error.message.contains("without admitting the write"));
                assert_eq!(fixture.snapshot().generation(), before.generation());
            }
            assert_eq!(
                fixture.snapshot().authenticated_principal(),
                before.authenticated_principal()
            );
            assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
            fixture.store.assert_async_only();
        }
    }
}

#[test]
fn application_async_control_rejects_unmatched_input_before_writing() {
    let fixture = Fixture::new(true);
    let before = fixture.snapshot();
    let responses = serde_json::from_value(serde_json::json!({
        "roots": {
            "role":"assistant", "model":"final-model",
            "content":{"type":"text","text":"wrong response kind"}
        }
    }))
    .unwrap();
    let mut operation = std::pin::pin!(fixture.runtime.update_task_with_cx(
        fixture.ctx.cx(),
        &fixture.task_id,
        &responses,
    ));
    assert_eq!(
        ready(poll_once(operation.as_mut())).unwrap_err().code,
        McpError::invalid_params("").code
    );
    assert_eq!(fixture.snapshot().generation(), before.generation());
    assert_eq!(fixture.store.update_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
    fixture.store.assert_async_only();
}

#[test]
fn application_async_control_ignores_unknown_input_keys_without_mutation() {
    let fixture = Fixture::new(true);
    let before = fixture.snapshot();
    let responses = serde_json::from_value(serde_json::json!({"other":{"roots":[]}})).unwrap();
    let mut operation = std::pin::pin!(fixture.runtime.update_task_with_cx(
        fixture.ctx.cx(),
        &fixture.task_id,
        &responses,
    ));
    ready(poll_once(operation.as_mut())).unwrap();
    assert_eq!(fixture.snapshot().generation(), before.generation());
    assert_eq!(fixture.store.update_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
    fixture.store.assert_async_only();
}

#[test]
fn application_async_control_generic_failure_after_commit_requires_reconciliation() {
    for cancel in [false, true] {
        let fixture = Fixture::new(true);
        fixture
            .store
            .fail_application_after_write
            .store(true, Ordering::SeqCst);
        let responses = roots_response();
        let mut operation = application_control(&fixture, &responses, cancel);
        let error = ready(poll_once(operation.as_mut())).unwrap_err();
        assert!(
            fixture.ctx.ensure_live().is_ok(),
            "the provider failed with a live caller"
        );
        assert_eq!(error.code, McpError::internal_error("").code);
        assert_eq!(
            error.data,
            Some(serde_json::json!({"reason":"TaskStateUnknown"}))
        );
        assert!(
            error
                .message
                .contains("Reconcile Task state before retrying")
        );
        assert!(
            !error.message.contains("test backend"),
            "provider text remains masked"
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        if cancel {
            assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
        } else {
            fixture.assert_accepted_roots();
        }
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn application_async_cancel_fences_readback_incarnation_before_execution_expiry() {
    let now = Arc::new(Mutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let mut store = AsyncControlStore::new();
    store.inner = InMemoryFinalTaskStore::with_clock_payload_and_execution_limits(
        4,
        InMemoryFinalTaskStore::DEFAULT_MAX_PAYLOAD_BYTES,
        FinalTaskExecutionLimits::new(
            StdDuration::from_millis(100),
            StdDuration::from_millis(100),
            3,
        )
        .unwrap(),
        Arc::new(move || *clock.lock().unwrap()),
    )
    .unwrap();
    let fixture = Fixture::with_store(false, Arc::new(store));
    fixture.elect_worker();
    let expected = fixture.snapshot();
    let foreign = expected
        .clone()
        .with_authenticated_principal(Some(Sha256Digest::from_bytes([98; 32])));
    let store = Arc::clone(&fixture.store);
    *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
        *now.lock().unwrap() += StdDuration::from_millis(100);
        *store.application_readback.lock().unwrap() = Some(foreign);
    }));
    let mut operation = std::pin::pin!(
        fixture
            .runtime
            .cancel_task_with_cx(fixture.ctx.cx(), &fixture.task_id)
    );
    let error = ready(poll_once(operation.as_mut())).unwrap_err();
    assert_eq!(
        error.data,
        Some(serde_json::json!({"reason":"TaskStateUnknown"}))
    );
    assert_eq!(
        fixture
            .store
            .application_expiry_calls
            .load(Ordering::SeqCst),
        1,
        "only the initial authorized snapshot reaches expiry, never the foreign readback"
    );
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
    assert_eq!(
        fixture.snapshot().authenticated_principal(),
        expected.authenticated_principal()
    );
    fixture.store.assert_async_only();
}

#[test]
fn application_async_cancel_requires_retained_intent_and_accepts_worker_consumption() {
    for fabricate in [false, true] {
        let fixture = Fixture::new(false);
        let (expected, fence) = fixture.elect_worker();
        fixture
            .store
            .lie_about_cancellation
            .store(fabricate, Ordering::SeqCst);
        if !fabricate {
            let store = Arc::clone(&fixture.store);
            *fixture.store.before_intent_read.lock().unwrap() = Some(Box::new(move || {
                let cancelled = FinalTask::Cancelled(
                    transition_terminal_final_task_base(
                        expected.task().base().clone(),
                        FinalTaskStatus::Cancelled,
                        Some("worker observed application cancellation".to_owned()),
                    )
                    .unwrap(),
                );
                store
                    .inner
                    .replace_task_and_clear_input_for_handoff_if_current(
                        &expected,
                        "async-worker",
                        fence,
                        true,
                        cancelled.clone(),
                        final_task_notification(&cancelled),
                    )
                    .unwrap()
                    .expect("elected worker records cancellation");
            }));
        }
        let mut operation = std::pin::pin!(
            fixture
                .runtime
                .cancel_task_with_cx(fixture.ctx.cx(), &fixture.task_id)
        );
        let result = ready(poll_once(operation.as_mut()));
        if fabricate {
            let error = result.unwrap_err();
            assert_eq!(
                error.data,
                Some(serde_json::json!({"reason":"TaskStateUnknown"}))
            );
            assert!(matches!(fixture.snapshot().task(), FinalTask::Working(_)));
            assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        } else {
            result.unwrap();
            assert!(matches!(fixture.snapshot().task(), FinalTask::Cancelled(_)));
            assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        }
        assert!(
            !fixture
                .store
                .inner
                .is_cancellation_requested(&fixture.task_id)
                .unwrap()
        );
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn application_async_intent_read_suspends_and_observes_caller_cancellation() {
    for cancel in [false, true] {
        let fixture = Fixture::new(false);
        fixture.elect_worker();
        fixture
            .store
            .inner
            .request_cancellation(&fixture.task_id)
            .unwrap();
        fixture.store.application_intent_gate.close();
        let mut operation = std::pin::pin!(
            fixture
                .runtime
                .is_cancellation_requested_with_cx(fixture.ctx.cx(), &fixture.task_id)
        );
        assert!(poll_once(operation.as_mut()).is_pending());
        if cancel {
            fixture
                .ctx
                .cx()
                .cancel_with(asupersync::types::CancelKind::User, None);
            assert_eq!(
                ready(poll_once(operation.as_mut())).unwrap_err().code,
                McpError::request_cancelled().code
            );
        } else {
            fixture.store.application_intent_gate.release();
            assert!(ready(poll_once(operation.as_mut())).unwrap());
        }
        assert_eq!(fixture.store.intent_reads.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn application_async_controls_keep_restricted_caller_at_storage_and_notification() {
    use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};
    let fixture = Fixture::new(true);
    let probes = Arc::new(AtomicUsize::new(0));
    let storage_probes = Arc::clone(&probes);
    *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
        assert!(!Cx::current().unwrap().capabilities().spawn);
        storage_probes.fetch_add(1, Ordering::SeqCst);
    }));
    let notification_probes = Arc::clone(&probes);
    let _observer = fixture
        .runtime
        .add_owned_notification_emitter(Arc::new(move |_, _| {
            assert!(!Cx::current().unwrap().capabilities().spawn);
            notification_probes.fetch_add(1, Ordering::SeqCst);
        }));
    let responses = roots_response();
    let mut operation = {
        let _host = Cx::set_current(Some(fixture.ctx.cx().clone()));
        let _restriction = Cx::push_restriction(CapSet::<false, true, true, true, true>::MASK);
        Box::pin(fixture.runtime.update_task_with_cx(
            fixture.ctx.cx(),
            &fixture.task_id,
            &responses,
        ))
    };
    ready(poll_once(operation.as_mut())).unwrap();
    assert_eq!(probes.load(Ordering::SeqCst), 2);
    fixture.assert_accepted_roots();
    fixture.store.assert_async_only();
}

struct RetentionAdmin {
    allowed: AtomicBool,
}

impl TaskRetentionAdministrator for RetentionAdmin {
    fn authorize(
        &self,
        _ctx: &McpContext,
        _action: &TaskRetentionAuthorization<'_>,
    ) -> McpResult<()> {
        if self.allowed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(McpError::invalid_request("test administrator was revoked"))
        }
    }
}

fn terminal_retention_fixture() -> (Fixture, Arc<RetentionAdmin>) {
    terminal_retention_fixture_from(Fixture::new(false))
}

fn terminal_retention_fixture_from(fixture: Fixture) -> (Fixture, Arc<RetentionAdmin>) {
    let current = fixture.snapshot();
    let terminal = FinalTask::Cancelled(
        transition_terminal_final_task_base(
            current.task().base().clone(),
            FinalTaskStatus::Cancelled,
            None,
        )
        .unwrap(),
    );
    fixture
        .store
        .inner
        .replace_task_and_clear_input_if_current(
            &current,
            terminal.clone(),
            final_task_notification(&terminal),
        )
        .unwrap()
        .expect("terminal fixture commits");
    let administrator = Arc::new(RetentionAdmin {
        allowed: AtomicBool::new(true),
    });
    fixture
        .runtime
        .install_retention_administrator(fixture.ctx.cx(), administrator.clone())
        .unwrap();
    (fixture, administrator)
}

fn inspect_retention(fixture: &Fixture) -> TaskRetentionTarget {
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&fixture.ctx, &fixture.task_id)
    );
    ready(poll_once(inspect.as_mut())).expect("authorized terminal inspection")
}

#[test]
fn async_retention_inspection_suspends_without_blocking_sibling_audit() {
    let (fixture, _administrator) = terminal_retention_fixture();
    fixture.store.payload_gate.close();
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&fixture.ctx, &fixture.task_id)
    );
    assert!(poll_once(inspect.as_mut()).is_pending());
    let mut audit = std::pin::pin!(fixture.runtime.task_retention_audit_with_context(
        &fixture.ctx,
        None,
        1,
    ));
    assert!(
        ready(poll_once(audit.as_mut()))
            .unwrap()
            .records()
            .is_empty()
    );
    fixture.store.payload_gate.release();
    let target = ready(poll_once(inspect.as_mut())).unwrap();
    assert_eq!(target.task_id(), &fixture.task_id);
    assert_eq!(target.generation(), fixture.snapshot().generation());
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.store.audit_calls.load(Ordering::SeqCst), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_denied_administrator_never_opens_payload_or_audit() {
    let (fixture, administrator) = terminal_retention_fixture();
    administrator.allowed.store(false, Ordering::SeqCst);
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&fixture.ctx, &fixture.task_id)
    );
    assert!(ready(poll_once(inspect.as_mut())).is_err());
    let mut audit = std::pin::pin!(fixture.runtime.task_retention_audit_with_context(
        &fixture.ctx,
        None,
        1,
    ));
    assert!(ready(poll_once(audit.as_mut())).is_err());
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.audit_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.inner.task_count(), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_suspended_reads_reject_revocation_before_returning_data() {
    for inspect in [true, false] {
        let (fixture, administrator) = terminal_retention_fixture();
        fixture.store.payload_gate.close();
        fixture.store.audit_gate.close();
        let mut read: Pin<Box<dyn Future<Output = McpResult<()>> + Send + '_>> = if inspect {
            Box::pin(async {
                fixture
                    .runtime
                    .inspect_task_retention_with_context(&fixture.ctx, &fixture.task_id)
                    .await
                    .map(|_| ())
            })
        } else {
            Box::pin(async {
                fixture
                    .runtime
                    .task_retention_audit_with_context(&fixture.ctx, None, 1)
                    .await
                    .map(|_| ())
            })
        };
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        administrator.allowed.store(false, Ordering::SeqCst);
        let error = ready(read.as_mut().poll(&mut Context::from_waker(Waker::noop())))
            .expect_err("revocation fences the still-parked read");
        assert_eq!(
            error.message,
            "Task retention administration is not authorized"
        );
        assert_eq!(fixture.store.inner.task_count(), 1);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_retention_cancelled_read_wakes_without_a_store_wakeup() {
    let (fixture, _administrator) = terminal_retention_fixture();
    fixture.store.payload_gate.close();
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut poll = Context::from_waker(&waker);
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&fixture.ctx, &fixture.task_id)
    );
    assert!(inspect.as_mut().poll(&mut poll).is_pending());
    fixture.ctx.request_cancellation().cancel();
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    assert!(ready(inspect.as_mut().poll(&mut poll)).is_err());
    assert_eq!(fixture.store.inner.task_count(), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_reclamation_revalidates_before_first_write() {
    for cancel in [false, true] {
        let (fixture, administrator) = terminal_retention_fixture();
        let target = inspect_retention(&fixture);
        let before = fixture.snapshot();
        let retained = fixture.store.inner.retained_payload_bytes();
        fixture.store.write_gate.close();
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut poll = Context::from_waker(&waker);
        let mut reclaim = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
            &fixture.ctx,
            &target,
            TaskRetentionReason::OperatorRequest,
        ));
        assert!(reclaim.as_mut().poll(&mut poll).is_pending());
        if cancel {
            fixture.ctx.request_cancellation().cancel();
            assert!(
                wakes.0.load(Ordering::SeqCst) > 0,
                "prewrite cancellation must wake the caller without storage progress"
            );
        } else {
            administrator.allowed.store(false, Ordering::SeqCst);
        }
        // Leave the provider parked. The runtime must settle a read-only wait
        // without requiring an unrelated storage wake or claiming a mutation.
        let error = ready(reclaim.as_mut().poll(&mut poll)).unwrap_err();
        if cancel {
            assert_eq!(error.code, McpError::request_cancelled().code);
        } else {
            assert_eq!(
                error.message,
                "Task retention administration is not authorized"
            );
        }
        assert!(!error.message.contains("may have committed"));
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
        let after = fixture.snapshot();
        assert_eq!(after.generation(), before.generation());
        assert!(final_tasks_match_exactly(after.task(), before.task()).unwrap());
        let audit = fixture
            .store
            .inner
            .task_retention_audit(&Cx::for_testing(), None, 1)
            .unwrap();
        assert!(audit.records().is_empty());
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_retention_committed_receipt_survives_cancellation_and_retry_is_idempotent() {
    for cancel_in_commit_poll in [false, true] {
        let (fixture, administrator) = terminal_retention_fixture();
        let target = inspect_retention(&fixture);
        if cancel_in_commit_poll {
            let cancellation = fixture.ctx.request_cancellation();
            let revoked = Arc::clone(&administrator);
            *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
                cancellation.cancel();
                revoked.allowed.store(false, Ordering::SeqCst);
            }));
        }
        fixture.store.retention_receipt_gate.close();
        let mut reclaim = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
            &fixture.ctx,
            &target,
            TaskRetentionReason::OperatorRequest,
        ));
        assert!(poll_once(reclaim.as_mut()).is_pending());
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.inner.task_count(), 0);
        if !cancel_in_commit_poll {
            fixture.ctx.request_cancellation().cancel();
            administrator.allowed.store(false, Ordering::SeqCst);
        }
        assert!(fixture.ctx.ensure_live().is_err());
        fixture.store.retention_receipt_gate.release();
        let committed = ready(poll_once(reclaim.as_mut())).unwrap();
        let TaskRetentionReclamation::Reclaimed(receipt) = committed else {
            panic!("a proven commit must retain its receipt");
        };
        administrator.allowed.store(true, Ordering::SeqCst);
        let fresh = McpContext::with_state(Cx::for_testing(), 2, fastmcp_core::SessionState::new());
        let mut retry = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
            &fresh,
            &target,
            TaskRetentionReason::SubjectRemoved,
        ));
        assert_eq!(
            ready(poll_once(retry.as_mut())).unwrap(),
            TaskRetentionReclamation::AlreadyReclaimed(receipt.clone()),
        );
        let mut audit = std::pin::pin!(
            fixture
                .runtime
                .task_retention_audit_with_context(&fresh, None, 1)
        );
        assert_eq!(
            ready(poll_once(audit.as_mut())).unwrap().records(),
            &[receipt]
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_retention_nonmutating_receipts_require_authority_after_write_admission() {
    for receipt_expired in [false, true] {
        for cancelled in [None, Some(false), Some(true)] {
            let now = Arc::new(Mutex::new(Instant::now()));
            let clock = Arc::clone(&now);
            let inner =
                InMemoryFinalTaskStore::with_clock(16, Arc::new(move || *clock.lock().unwrap()))
                    .unwrap();
            let store = Arc::new(AsyncControlStore {
                inner,
                ..AsyncControlStore::new()
            });
            let (fixture, administrator) =
                terminal_retention_fixture_from(Fixture::with_store(false, store));
            let target = inspect_retention(&fixture);
            let mut first = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
                &fixture.ctx,
                &target,
                TaskRetentionReason::RetentionPolicy,
            ));
            let TaskRetentionReclamation::Reclaimed(receipt) =
                ready(poll_once(first.as_mut())).unwrap()
            else {
                panic!("the original terminal generation must reclaim");
            };
            if receipt_expired {
                let mut now = now.lock().unwrap();
                *now = now.checked_add(StdDuration::from_hours(48)).unwrap();
            }
            // The provider runs its write-admission checkpoint in both cases.
            // The exact store transaction then returns an old receipt or a
            // failed comparison, without performing another reclamation.
            fixture.store.retention_receipt_gate.close();
            let mut repeated = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
                &fixture.ctx,
                &target,
                TaskRetentionReason::OperatorRequest,
            ));
            assert!(poll_once(repeated.as_mut()).is_pending());
            assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
            if let Some(cancel) = cancelled {
                if cancel {
                    fixture.ctx.request_cancellation().cancel();
                } else {
                    administrator.allowed.store(false, Ordering::SeqCst);
                }
            }
            fixture.store.retention_receipt_gate.release();
            let outcome = ready(poll_once(repeated.as_mut()));
            if let Some(cancel) = cancelled {
                let error = outcome.expect_err("a nonmutating receipt needs current authority");
                if cancel {
                    assert_eq!(error.code, McpError::request_cancelled().code);
                } else {
                    assert_eq!(
                        error.message,
                        "Task retention administration is not authorized"
                    );
                }
                assert!(!error.message.contains("may have committed"));
            } else if receipt_expired {
                assert_eq!(outcome.unwrap(), TaskRetentionReclamation::NotCurrent);
            } else {
                assert_eq!(
                    outcome.unwrap(),
                    TaskRetentionReclamation::AlreadyReclaimed(receipt)
                );
            }
            assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.store.inner.task_count(), 0);
            assert_eq!(fixture.store.inner.retained_payload_bytes(), 0);
            fixture.store.assert_async_only();
        }
    }
}

#[test]
fn async_retention_rejects_foreign_runtime_target_before_backend_mutation() {
    let (fixture, _administrator) = terminal_retention_fixture();
    let target = inspect_retention(&fixture);
    let other = FinalTaskRuntime::new(
        fixture.store.clone(),
        FinalTaskRuntimeConfig::new(60_000, None).unwrap(),
        Arc::new(|_| {}),
    );
    other
        .install_retention_administrator(
            fixture.ctx.cx(),
            Arc::new(RetentionAdmin {
                allowed: AtomicBool::new(true),
            }),
        )
        .unwrap();
    let mut reclaim = std::pin::pin!(other.reclaim_task_retention_with_context(
        &fixture.ctx,
        &target,
        TaskRetentionReason::OperatorRequest,
    ));
    let error = ready(poll_once(reclaim.as_mut())).unwrap_err();
    assert_eq!(
        error.message,
        "Task retention target belongs to another runtime"
    );
    assert_eq!(fixture.store.retention_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.inner.task_count(), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_old_target_cannot_reclaim_a_reused_task_identifier() {
    let (fixture, _administrator) = terminal_retention_fixture();
    let target = inspect_retention(&fixture);
    let original = fixture.snapshot();
    let old_receipt = fixture
        .store
        .inner
        .reclaim_terminal_task_if_current(
            fixture.ctx.cx(),
            &fixture.task_id,
            target.generation(),
            TaskRetentionReason::RetentionPolicy,
        )
        .unwrap()
        .receipt()
        .unwrap()
        .clone();
    fixture
        .store
        .inner
        .create_task(
            original.task().clone(),
            final_task_notification(original.task()),
        )
        .unwrap();
    let successor = fixture.snapshot();
    assert!(successor.generation() > target.generation());
    let mut reclaim = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
        &fixture.ctx,
        &target,
        TaskRetentionReason::SubjectRemoved,
    ));
    assert_eq!(
        ready(poll_once(reclaim.as_mut())).unwrap(),
        TaskRetentionReclamation::AlreadyReclaimed(old_receipt),
    );
    assert_eq!(fixture.snapshot().generation(), successor.generation());
    assert_eq!(fixture.store.inner.task_count(), 1);
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_rejects_substituted_receipts_and_ambiguous_write_errors() {
    for substitute in [true, false] {
        let (fixture, _administrator) = terminal_retention_fixture();
        let target = inspect_retention(&fixture);
        fixture
            .store
            .substitute_retention_receipt
            .store(substitute, Ordering::SeqCst);
        fixture
            .store
            .fail_reclamation_after_write
            .store(!substitute, Ordering::SeqCst);
        let mut reclaim = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
            &fixture.ctx,
            &target,
            TaskRetentionReason::RetentionPolicy,
        ));
        let error = ready(poll_once(reclaim.as_mut())).unwrap_err();
        assert_eq!(error.code, McpError::internal_error("").code);
        if substitute {
            assert_eq!(
                error.message,
                "Task retention backend returned an unrelated receipt"
            );
        } else {
            assert!(
                error
                    .message
                    .contains("Task retention reclamation may have committed")
            );
        }
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.inner.task_count(), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_retention_audit_rejects_backend_page_and_cursor_widening() {
    for violation in 0..4 {
        let (fixture, _administrator) = terminal_retention_fixture();
        let receipt = TaskRetentionReceipt::new(
            1,
            &fixture.task_id,
            fixture.snapshot().generation(),
            TaskRetentionReason::OperatorRequest,
            0,
        )
        .unwrap();
        let mut page = TaskRetentionAuditPage::new(vec![receipt.clone()], None, 1, 128).unwrap();
        let mut after = None;
        match violation {
            0 => {
                let mut second = receipt;
                second.sequence = 2;
                page.records.push(second);
                page.retained_records = 2;
            }
            1 => page.retained_records = TaskRetentionPolicy::default().max_records() + 1,
            2 => page.retained_bytes = TaskRetentionPolicy::default().max_bytes() + 1,
            _ => after = Some(1),
        }
        *fixture.store.audit_override.lock().unwrap() = Some(page);
        let mut audit = std::pin::pin!(fixture.runtime.task_retention_audit_with_context(
            &fixture.ctx,
            after,
            1,
        ));
        let error = ready(poll_once(audit.as_mut())).unwrap_err();
        assert_eq!(
            error.message,
            "Task retention backend exceeded its audit bounds"
        );
        assert_eq!(fixture.store.inner.task_count(), 1);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_control_caller_cancellation_wakes_parked_metadata_and_payload_reads() {
    for metadata in [true, false] {
        let fixture = Fixture::new(true);
        let before = fixture.snapshot();
        if metadata {
            fixture.store.metadata_gate.close();
        } else {
            fixture.store.payload_gate.close();
        }
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut poll = Context::from_waker(&waker);
        let mut request = std::pin::pin!(fixture.runtime.task_for_request_with_cx(
            &fixture.ctx,
            &fixture.task_id,
            TaskAccessAction::Get,
        ));
        assert!(request.as_mut().poll(&mut poll).is_pending());
        let before_cancel = wakes.0.load(Ordering::SeqCst);
        fixture.ctx.cx().set_cancel_requested(true);
        assert!(
            wakes.0.load(Ordering::SeqCst) > before_cancel,
            "caller cancellation must wake the parked read without storage progress"
        );
        assert!(!fixture.ctx.request_cancellation().is_cancel_requested());
        let error = ready(request.as_mut().poll(&mut poll)).unwrap_err();
        assert_eq!(error.code, McpError::request_cancelled().code);
        if metadata {
            assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
        }
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        let after = fixture.snapshot();
        assert_eq!(after.generation(), before.generation());
        assert!(final_tasks_match_exactly(after.task(), before.task()).unwrap());
        let after_completion = wakes.0.load(Ordering::SeqCst);
        fixture.store.metadata_gate.release();
        fixture.store.payload_gate.release();
        assert_eq!(wakes.0.load(Ordering::SeqCst), after_completion);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_retention_caller_cancellation_wakes_prewrite_without_mutation() {
    let (fixture, _administrator) = terminal_retention_fixture();
    let target = inspect_retention(&fixture);
    let before = fixture.snapshot();
    let retained = fixture.store.inner.retained_payload_bytes();
    fixture.store.write_gate.close();
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut poll = Context::from_waker(&waker);
    let mut reclaim = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
        &fixture.ctx,
        &target,
        TaskRetentionReason::OperatorRequest,
    ));
    assert!(reclaim.as_mut().poll(&mut poll).is_pending());
    let before_cancel = wakes.0.load(Ordering::SeqCst);
    fixture.ctx.cx().set_cancel_requested(true);
    assert!(wakes.0.load(Ordering::SeqCst) > before_cancel);
    let error = ready(reclaim.as_mut().poll(&mut poll)).unwrap_err();
    assert_eq!(error.code, McpError::request_cancelled().code);
    assert!(!error.message.contains("may have committed"));
    assert!(!fixture.ctx.request_cancellation().is_cancel_requested());
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
    let after = fixture.snapshot();
    assert_eq!(after.generation(), before.generation());
    assert!(final_tasks_match_exactly(after.task(), before.task()).unwrap());
    let audit = fixture
        .store
        .inner
        .task_retention_audit(&Cx::for_testing(), None, 1)
        .unwrap();
    assert!(audit.records().is_empty());
    let after_completion = wakes.0.load(Ordering::SeqCst);
    fixture.store.write_gate.release();
    assert_eq!(wakes.0.load(Ordering::SeqCst), after_completion);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_committed_receipt_survives_caller_cancellation() {
    for cancel_in_commit_poll in [false, true] {
        let (fixture, _administrator) = terminal_retention_fixture();
        let target = inspect_retention(&fixture);
        if cancel_in_commit_poll {
            let caller = fixture.ctx.cx().clone();
            *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
                caller.set_cancel_requested(true);
            }));
        }
        fixture.store.retention_receipt_gate.close();
        let mut reclaim = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
            &fixture.ctx,
            &target,
            TaskRetentionReason::OperatorRequest,
        ));
        assert!(poll_once(reclaim.as_mut()).is_pending());
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.inner.task_count(), 0);
        if !cancel_in_commit_poll {
            fixture.ctx.cx().set_cancel_requested(true);
        }
        assert!(fixture.ctx.ensure_live().is_err());
        assert!(!fixture.ctx.request_cancellation().is_cancel_requested());
        assert!(
            poll_once(reclaim.as_mut()).is_pending(),
            "an admitted write retains its receipt future after caller cancellation"
        );
        fixture.store.retention_receipt_gate.release();
        let TaskRetentionReclamation::Reclaimed(receipt) =
            ready(poll_once(reclaim.as_mut())).unwrap()
        else {
            panic!("caller cancellation cannot erase an acknowledged reclamation");
        };
        let fresh = McpContext::with_state(Cx::for_testing(), 2, fastmcp_core::SessionState::new());
        let mut retry = std::pin::pin!(fixture.runtime.reclaim_task_retention_with_context(
            &fresh,
            &target,
            TaskRetentionReason::SubjectRemoved,
        ));
        assert_eq!(
            ready(poll_once(retry.as_mut())).unwrap(),
            TaskRetentionReclamation::AlreadyReclaimed(receipt.clone()),
        );
        let mut audit = std::pin::pin!(
            fixture
                .runtime
                .task_retention_audit_with_context(&fresh, None, 1)
        );
        assert_eq!(
            ready(poll_once(audit.as_mut())).unwrap().records(),
            &[receipt]
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.inner.retained_payload_bytes(), 0);
        fixture.store.assert_async_only();
    }
}

#[test]
fn async_retention_inspection_preserves_zero_cost_and_sibling_authority() {
    let (fixture, _administrator) = terminal_retention_fixture();
    let cx = Cx::for_testing_with_budget(
        asupersync::Budget::new()
            .with_poll_quota(32)
            .with_cost_quota(0),
    );
    let ctx = McpContext::new(cx.clone(), 2);
    let sibling = McpContext::new(cx.clone(), 3);
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&ctx, &fixture.task_id)
    );
    let target = ready(poll_once(inspect.as_mut()))
        .expect("inspection spends poll authority without inventing a cost charge");
    assert_eq!(target.task_id(), &fixture.task_id);
    assert_eq!(target.generation(), fixture.snapshot().generation());
    assert!(
        ctx.budget().poll_quota < 32,
        "request admission is charged locally"
    );
    assert_eq!(ctx.budget().cost_quota, Some(0));
    assert_eq!(
        cx.budget().poll_quota,
        32,
        "the ambient budget is unchanged"
    );
    assert!(!cx.is_cancel_requested());
    assert!(
        sibling.checkpoint().is_ok(),
        "a sibling keeps its own poll ledger"
    );
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 1);
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_exhausted_request_is_refused_before_provider_lookup() {
    let (fixture, _administrator) = terminal_retention_fixture();
    let cx = Cx::for_testing();
    let ctx = McpContext::new(cx.clone(), 2)
        .with_budget_ceiling(asupersync::Budget::new().with_poll_quota(0));
    let sibling = McpContext::new(cx.clone(), 3);
    let before = fixture.snapshot();
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&ctx, &fixture.task_id)
    );
    let error = ready(poll_once(inspect.as_mut()))
        .expect_err("an exhausted request-local poll ceiling cannot authorize a lookup");
    assert_eq!(error.code, McpError::request_cancelled().code);
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.snapshot().generation(), before.generation());
    assert_eq!(fixture.store.inner.task_count(), 1);
    assert!(!cx.is_cancel_requested());
    assert!(sibling.checkpoint().is_ok());
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_inspection_observes_clone_shared_quota_after_suspension() {
    let (fixture, _administrator) = terminal_retention_fixture();
    let cx = Cx::for_testing();
    let ctx = McpContext::new(cx.clone(), 2)
        .with_budget_ceiling(asupersync::Budget::new().with_poll_quota(32));
    let sibling = McpContext::new(cx.clone(), 3);
    let before = fixture.snapshot();
    fixture.store.payload_gate.close();
    let mut inspect = std::pin::pin!(
        fixture
            .runtime
            .inspect_task_retention_with_context(&ctx, &fixture.task_id)
    );
    assert!(poll_once(inspect.as_mut()).is_pending());
    assert!(
        ctx.budget().poll_quota < 32,
        "pending admission charges the shared request ledger"
    );
    let tightened = ctx
        .clone()
        .with_budget_ceiling(asupersync::Budget::new().with_poll_quota(0));
    fixture.store.payload_gate.release();
    let error = ready(poll_once(inspect.as_mut()))
        .expect_err("a stored reply cannot escape after a clone exhausts request authority");
    assert_eq!(error.code, McpError::request_cancelled().code);
    assert_eq!(tightened.budget().poll_quota, 0);
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.snapshot().generation(), before.generation());
    assert!(!cx.is_cancel_requested());
    assert!(sibling.checkpoint().is_ok());
    fixture.store.assert_async_only();
}

fn virtual_deadline_caller() -> (
    asupersync::runtime::Runtime,
    Cx,
    Arc<asupersync::time::VirtualClock>,
    asupersync::time::TimerDriverHandle,
) {
    let clock = Arc::new(asupersync::time::VirtualClock::new());
    let timer = asupersync::time::TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .with_timer_driver(timer.clone())
        .build()
        .unwrap();
    let caller = runtime.request_cx_with_budget(Budget::INFINITE);
    (runtime, caller, clock, timer)
}

fn advance_virtual_deadline(
    runtime: &asupersync::runtime::Runtime,
    clock: &asupersync::time::VirtualClock,
    timer: &asupersync::time::TimerDriverHandle,
    nanoseconds: u64,
) -> usize {
    // Loan the caller's worker to this turn so it cannot process the virtual
    // timer between advancing the clock and observing the exact fired count.
    runtime.block_on(async {
        clock.advance(nanoseconds);
        timer.process_timers()
    })
}

#[test]
fn application_async_original_deadline_releases_silent_prewrite_and_intent_waits() {
    for operation in 0..3 {
        let (host, clock_caller, clock, timer) = virtual_deadline_caller();
        let caller = host.request_cx_with_budget(
            Budget::INFINITE.with_deadline(clock_caller.now().saturating_add_nanos(1_000_000_000)),
        );
        let mut fixture = Fixture::new(true);
        fixture.ctx = fixture.ctx.clone().with_request_cx(caller.clone());
        let before = fixture.snapshot();
        let retained = fixture.store.inner.retained_payload_bytes();
        fixture.store.write_gate.close();
        fixture.store.application_intent_gate.close();
        let responses = roots_response();
        let mut pending: Pin<Box<dyn Future<Output = McpResult<()>> + Send + '_>> =
            if operation == 2 {
                Box::pin(async {
                    fixture
                        .runtime
                        .is_cancellation_requested_with_cx(fixture.ctx.cx(), &fixture.task_id)
                        .await
                        .map(|_| ())
                })
            } else {
                application_control(&fixture, &responses, operation == 1)
            };
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut poll = Context::from_waker(&waker);
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        assert_eq!(
            timer.pending_count(),
            1,
            "the original caller owns the deadline timer"
        );
        let before_deadline = wakes.0.load(Ordering::SeqCst);
        assert_eq!(
            advance_virtual_deadline(&host, &clock, &timer, 1_000_000_000),
            1
        );
        assert!(
            wakes.0.load(Ordering::SeqCst) > before_deadline,
            "deadline expiry wakes the operation without storage progress"
        );
        let error = ready(pending.as_mut().poll(&mut poll)).unwrap_err();
        assert_eq!(error.code, McpError::request_cancelled().code);
        assert!(!error.message.contains("may have committed"));
        assert!(
            !caller.is_cancel_requested(),
            "the deadline did not cancel the parent region"
        );
        assert!(!fixture.store.write_gate.open.load(Ordering::SeqCst));
        assert!(
            !fixture
                .store
                .application_intent_gate
                .open
                .load(Ordering::SeqCst)
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
        assert_eq!(fixture.snapshot().generation(), before.generation());
        assert!(final_tasks_match_exactly(fixture.snapshot().task(), before.task()).unwrap());
        assert_eq!(fixture.notifications.load(Ordering::SeqCst), 0);
        assert_eq!(timer.pending_count(), 0);
        fixture.store.assert_async_only();
        drop(pending);
        drop(fixture);
        drop(caller);
        drop(clock_caller);
        assert!(host.shutdown_timeout(StdDuration::from_secs(1)));
    }
}

#[test]
fn async_control_deadlines_wake_parked_operations_and_follow_shared_tightening() {
    for operation in 0..4 {
        let (host, caller, clock, timer) = virtual_deadline_caller();
        let (mut fixture, _administrator) = terminal_retention_fixture();
        let target = inspect_retention(&fixture);
        fixture.ctx = fixture.ctx.clone().with_request_cx(caller.clone());
        let before = fixture.snapshot();
        let retained = fixture.store.inner.retained_payload_bytes();
        fixture.store.metadata_gate.close();
        fixture.store.payload_gate.close();
        fixture.store.audit_gate.close();
        fixture.store.write_gate.close();
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut poll = Context::from_waker(&waker);
        let mut pending: Pin<Box<dyn Future<Output = McpResult<()>> + Send + '_>> = match operation
        {
            0 => Box::pin(async {
                fixture
                    .runtime
                    .task_for_request_with_cx(&fixture.ctx, &fixture.task_id, TaskAccessAction::Get)
                    .await
                    .map(|_| ())
            }),
            1 => Box::pin(async {
                fixture
                    .runtime
                    .inspect_task_retention_with_context(&fixture.ctx, &fixture.task_id)
                    .await
                    .map(|_| ())
            }),
            2 => Box::pin(async {
                fixture
                    .runtime
                    .task_retention_audit_with_context(&fixture.ctx, None, 1)
                    .await
                    .map(|_| ())
            }),
            _ => Box::pin(async {
                fixture
                    .runtime
                    .reclaim_task_retention_with_context(
                        &fixture.ctx,
                        &target,
                        TaskRetentionReason::OperatorRequest,
                    )
                    .await
                    .map(|_| ())
            }),
        };
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        assert_eq!(
            timer.pending_count(),
            0,
            "an infinite budget needs no timer"
        );
        let before_tightening = wakes.0.load(Ordering::SeqCst);
        let _first_ceiling = fixture.ctx.clone().with_budget_ceiling(
            Budget::INFINITE.with_deadline(caller.now().saturating_add_nanos(3_000_000_000)),
        );
        assert!(wakes.0.load(Ordering::SeqCst) > before_tightening);
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        assert_eq!(timer.pending_count(), 1);
        let before_tightening = wakes.0.load(Ordering::SeqCst);
        let _earlier_ceiling = fixture.ctx.clone().with_budget_ceiling(
            Budget::INFINITE.with_deadline(caller.now().saturating_add_nanos(1_000_000_000)),
        );
        assert!(wakes.0.load(Ordering::SeqCst) > before_tightening);
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        assert_eq!(
            timer.pending_count(),
            0,
            "the superseded timer is retired before yielding"
        );
        assert!(pending.as_mut().poll(&mut poll).is_pending());
        assert_eq!(timer.pending_count(), 1);
        let before_widening = wakes.0.load(Ordering::SeqCst);
        let _wider_ceiling = fixture.ctx.clone().with_budget_ceiling(
            Budget::INFINITE.with_deadline(caller.now().saturating_add_nanos(10_000_000_000)),
        );
        assert_eq!(wakes.0.load(Ordering::SeqCst), before_widening);
        let before_expiry = wakes.0.load(Ordering::SeqCst);
        assert_eq!(
            advance_virtual_deadline(&host, &clock, &timer, 1_000_000_000),
            1
        );
        assert!(
            wakes.0.load(Ordering::SeqCst) > before_expiry,
            "the tightened deadline wakes the caller without storage progress"
        );
        let error = ready(pending.as_mut().poll(&mut poll)).unwrap_err();
        assert_eq!(error.code, McpError::request_cancelled().code);
        assert!(!error.message.contains("may have committed"));
        assert!(fixture.ctx.deadline_expired());
        assert!(!caller.is_cancel_requested());
        assert!(!fixture.ctx.request_cancellation().is_cancel_requested());
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.store.inner.retained_payload_bytes(), retained);
        let after = fixture.snapshot();
        assert_eq!(after.generation(), before.generation());
        assert!(final_tasks_match_exactly(after.task(), before.task()).unwrap());
        assert_eq!(timer.pending_count(), 0);
        let after_completion = wakes.0.load(Ordering::SeqCst);
        fixture.store.metadata_gate.release();
        fixture.store.payload_gate.release();
        fixture.store.audit_gate.release();
        fixture.store.write_gate.release();
        assert_eq!(wakes.0.load(Ordering::SeqCst), after_completion);
        fixture.store.assert_async_only();
        drop(pending);
        drop(fixture);
        drop(caller);
        assert!(host.shutdown_timeout(StdDuration::from_secs(1)));
    }
}

#[test]
fn request_deadline_wait_defers_expiry_until_framework_mask_release() {
    let (host, caller, clock, timer) = virtual_deadline_caller();
    let ctx = McpContext::new(caller.clone(), 1)
        .with_operation_deadline(Some(caller.now().saturating_add_nanos(1_000_000_000)));
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut poll = Context::from_waker(&waker);
    let mut elapsed = Box::pin(ctx.request_deadline_elapsed());
    assert!(elapsed.as_mut().poll(&mut poll).is_pending());
    assert_eq!(timer.pending_count(), 1);
    let before_release = ctx
        .masked(|| {
            let before_expiry = wakes.0.load(Ordering::SeqCst);
            assert_eq!(
                advance_virtual_deadline(&host, &clock, &timer, 1_000_000_000),
                1
            );
            assert!(wakes.0.load(Ordering::SeqCst) > before_expiry);
            assert!(ctx.ensure_live().is_ok());
            assert!(elapsed.as_mut().poll(&mut poll).is_pending());
            assert_eq!(
                timer.pending_count(),
                0,
                "masked expiry retains no expired timer"
            );
            wakes.0.load(Ordering::SeqCst)
        })
        .unwrap();
    assert!(wakes.0.load(Ordering::SeqCst) > before_release);
    ready(elapsed.as_mut().poll(&mut poll)).unwrap();
    assert!(ctx.deadline_expired());
    assert!(!caller.is_cancel_requested());
    assert!(!ctx.request_cancellation().is_cancel_requested());
    assert_eq!(timer.pending_count(), 0);
    drop(elapsed);
    drop(ctx);
    drop(caller);
    assert!(host.shutdown_timeout(StdDuration::from_secs(1)));
}

#[test]
fn async_control_deadline_uses_caller_clock_and_rejects_lost_time_authority() {
    use asupersync::cx::cap::CapMask;

    let (caller_runtime, caller, _caller_clock, caller_timer) = virtual_deadline_caller();
    let (host_runtime, host, host_clock, host_timer) = virtual_deadline_caller();
    host_clock.advance(10_000_000_000);
    let (mut fixture, _administrator) = terminal_retention_fixture();
    fixture.ctx = fixture
        .ctx
        .clone()
        .with_request_cx(caller.clone())
        .with_operation_deadline(Some(caller.now().saturating_add_nanos(1_000_000_000)));
    fixture.store.metadata_gate.close();
    let installed = Cx::set_current(Some(host.clone()));
    let mut pending = Box::pin(fixture.runtime.task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        TaskAccessAction::Get,
    ));
    assert!(poll_once(pending.as_mut()).is_pending());
    assert_eq!(caller_timer.pending_count(), 1);
    assert_eq!(host_timer.pending_count(), 0);
    assert_eq!(Cx::current().unwrap().now(), host.now());
    assert_eq!(
        advance_virtual_deadline(&host_runtime, &host_clock, &host_timer, 1_000_000_000),
        0
    );
    assert!(
        poll_once(pending.as_mut()).is_pending(),
        "the foreign clock cannot expire the caller"
    );
    let error = {
        let _restriction = Cx::push_restriction(CapMask::none());
        ready(poll_once(pending.as_mut())).unwrap_err()
    };
    assert!(error.message.contains("caller's timer driver"));
    assert_eq!(caller_timer.pending_count(), 0);
    assert_eq!(host_timer.pending_count(), 0);
    assert_eq!(fixture.store.payload_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
    fixture.store.assert_async_only();
    drop(pending);
    drop(installed);
    drop(fixture);
    drop(caller);
    drop(host);
    assert!(caller_runtime.shutdown_timeout(StdDuration::from_secs(1)));
    assert!(host_runtime.shutdown_timeout(StdDuration::from_secs(1)));
}

#[test]
fn async_control_timed_driverless_context_allows_ready_storage_but_refuses_pending_storage() {
    let (mut fixture, _administrator) = terminal_retention_fixture();
    fixture.ctx = fixture.ctx.clone().with_operation_deadline(Some(
        fixture.ctx.cx().now().saturating_add_nanos(60_000_000_000),
    ));
    assert!(fixture.ctx.cx().timer_driver().is_none());
    let before = fixture.snapshot();
    {
        let mut immediate = std::pin::pin!(fixture.runtime.task_for_request_with_cx(
            &fixture.ctx,
            &fixture.task_id,
            TaskAccessAction::Get,
        ));
        let snapshot = ready(poll_once(immediate.as_mut())).unwrap();
        assert_eq!(snapshot.generation(), before.generation());
    }
    fixture.store.metadata_gate.close();
    let mut pending = std::pin::pin!(fixture.runtime.task_for_request_with_cx(
        &fixture.ctx,
        &fixture.task_id,
        TaskAccessAction::Get,
    ));
    let error = ready(poll_once(pending.as_mut())).unwrap_err();
    assert!(error.message.contains("caller's timer driver"));
    assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.snapshot().generation(), before.generation());
    fixture.store.assert_async_only();
}

#[test]
fn async_retention_admitted_write_retires_deadline_and_settles_receipt_after_expiry() {
    for expire_in_commit_poll in [false, true] {
        let (host, caller, clock, timer) = virtual_deadline_caller();
        let (mut fixture, _administrator) = terminal_retention_fixture();
        let target = inspect_retention(&fixture);
        fixture.ctx = fixture
            .ctx
            .clone()
            .with_request_cx(caller.clone())
            .with_operation_deadline(Some(caller.now().saturating_add_nanos(1_000_000_000)));
        fixture.store.write_gate.close();
        fixture.store.retention_receipt_gate.close();
        if expire_in_commit_poll {
            let clock = Arc::clone(&clock);
            *fixture.store.after_write.lock().unwrap() = Some(Box::new(move || {
                clock.advance(1_000_000_000);
            }));
        }
        let mut reclaim = Box::pin(fixture.runtime.reclaim_task_retention_with_context(
            &fixture.ctx,
            &target,
            TaskRetentionReason::OperatorRequest,
        ));
        assert!(poll_once(reclaim.as_mut()).is_pending());
        assert_eq!(timer.pending_count(), 1, "a prewrite wait is bounded");
        fixture.store.write_gate.release();
        assert!(poll_once(reclaim.as_mut()).is_pending());
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.inner.task_count(), 0);
        assert_eq!(
            timer.pending_count(),
            0,
            "write admission retires the abandonment timer"
        );
        if !expire_in_commit_poll {
            assert_eq!(
                advance_virtual_deadline(&host, &clock, &timer, 1_000_000_000),
                0
            );
        }
        assert!(fixture.ctx.deadline_expired());
        assert!(!caller.is_cancel_requested());
        assert!(!fixture.ctx.request_cancellation().is_cancel_requested());
        assert!(
            poll_once(reclaim.as_mut()).is_pending(),
            "expiry cannot abandon an admitted receipt"
        );
        fixture.store.retention_receipt_gate.release();
        let TaskRetentionReclamation::Reclaimed(receipt) =
            ready(poll_once(reclaim.as_mut())).unwrap()
        else {
            panic!("deadline expiry cannot erase a proven reclamation");
        };
        let fresh = McpContext::new(caller.clone(), 2);
        let mut retry = Box::pin(fixture.runtime.reclaim_task_retention_with_context(
            &fresh,
            &target,
            TaskRetentionReason::SubjectRemoved,
        ));
        assert_eq!(
            ready(poll_once(retry.as_mut())).unwrap(),
            TaskRetentionReclamation::AlreadyReclaimed(receipt.clone()),
        );
        let mut audit = Box::pin(
            fixture
                .runtime
                .task_retention_audit_with_context(&fresh, None, 1),
        );
        assert_eq!(
            ready(poll_once(audit.as_mut())).unwrap().records(),
            &[receipt]
        );
        assert_eq!(fixture.store.committed_writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.store.inner.retained_payload_bytes(), 0);
        fixture.store.assert_async_only();
        drop(audit);
        drop(retry);
        drop(reclaim);
        drop(fresh);
        drop(fixture);
        drop(caller);
        assert!(host.shutdown_timeout(StdDuration::from_secs(1)));
    }
}
