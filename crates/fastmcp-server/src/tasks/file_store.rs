//! Crash-safe, capability-relative filesystem-backed [`FinalTaskStore`].
//!
//! [`FileFinalTaskStore`] provides local durable persistence for MCP 2026-07-28
//! Tasks (`io.modelcontextprotocol/tasks`) on top of the same CAS generation,
//! dispatch-fencing, per-principal quota, execution-budget, cancellation-reserve,
//! and retention-audit invariants enforced by [`InMemoryFinalTaskStore`].
//!
//! # Durability and Safety Model
//!
//! - **Capability-relative filesystem access:** all reads, temporary-file
//!   creates, renames, and lock opens execute strictly beneath a retained
//!   [`cap_std::fs::Dir`] handle opened for the store directory, refusing
//!   symlink store roots and nonregular state/lock files. State and lock opens
//!   refuse final-component symlinks and use nonblocking descriptors so a FIFO
//!   cannot wait for a peer before its descriptor type is checked.
//! - **Exclusive single-owner lock:** opening a store acquires a non-blocking
//!   exclusive advisory file lock (`tasks.lock`) via [`std::fs::File::try_lock`]
//!   for the lifetime of the store, failing closed if another live instance owns
//!   the directory.
//! - **Atomic checksummed commits:** every mutating transition serializes a
//!   canonical JSON payload, computes its SHA-256 digest via `fastmcp-core`,
//!   writes a sibling temp file (`state.v1.tmp.<pid>.<seq>`, mode `0o600` on
//!   Unix, `create_new(true)`), calls `sync_all()`, atomically renames it onto
//!   `state.v1.json`, and syncs the parent directory. The unkeyed checksum
//!   detects corruption. It cannot authenticate the writer.
//! - **Commit uncertainty:** a failure before attempting the rename restores the
//!   prior in-memory state and permits another operation. Once replacement is
//!   attempted, a rename or directory-sync failure may conceal a committed
//!   snapshot. The store retains that attempted state and quarantines all Task
//!   reads, controls and recovery until it is dropped and reopened. An error at
//!   this boundary never proves that the Task transition did not happen.
//! - **Serialized admission:** authoritative reads share the transaction lock
//!   with writes, so they cannot observe a staged transition before its commit
//!   outcome. Aggregate operator gauges remain last-known process observations,
//!   including during quarantine; they prove neither availability nor durability.
//! - **Read-side maintenance:** reads that retire an expired lease, cancellation,
//!   Task, or audit entry commit that change before returning. Unchanged reads
//!   need no full-state rollback copy or snapshot write. A maintenance commit
//!   failure quarantines the store even when replacement was not attempted:
//!   read maintenance has no rollback copy from which to restore live state.
//! - **Fail-closed recovery:** reopening validates magic, format version,
//!   bounded size, SHA-256 digest, task shapes, matching notifications,
//!   execution budgets, and quota limits. Tasks whose TTL elapsed while offline
//!   are immediately reclaimed; active worker leases from a crashed process are
//!   fenced by advancing generation. Pending cancellation atomically retires
//!   both `working` and `input_required` tasks to `cancelled`.
//! - **Conservative restart clocks:** recovery refuses a wall clock earlier
//!   than the committed snapshot, and later commits cannot move that timestamp
//!   backwards. Clock sampling latency consumes retention, execution, and audit
//!   lifetimes instead of adding time during the monotonic/wall-clock bridge.
//! - **Restart authorization:** persisted original tool names recover as
//!   unavailable registrations. Wire access and worker execution remain denied
//!   until the embedding explicitly reviews and reauthorizes the exact Task
//!   through [`crate::Server::reauthorize_file_task`]. The embedding can discover
//!   retained records through [`FileFinalTaskStore::reauthorization_page`],
//!   including Tasks without runnable work. Current owner, access, execution,
//!   and output-schema checks continue to apply after that decision.
//!
//! # Explicit No-Claim Boundary
//!
//! This adapter requires Unix directory-fsync and exclusive descriptor locking
//! semantics and fails closed on non-Unix targets rather than silently omitting
//! directory durability flushes. Callers that already hold a capability
//! [`cap_std::fs::Dir`] should prefer [`FileFinalTaskStore::open_in_dir`] to
//! avoid ambient path-open TOCTOU windows. It uses synchronous host filesystem
//! I/O beneath `cap-std` and advisory locking. It does **not** claim
//! POSIX-kernel preemption of uninterruptible disk syscalls (e.g., hung
//! NFS/FUSE mounts), cross-host distributed consensus, or cryptographic
//! confidentiality of task payloads on disk (payload integrity is verified with
//! SHA-256; encryption at rest belongs to an envelope-encryption layer or
//! encrypted volume). The store directory must remain under trusted ownership:
//! advisory locking and no-follow opens do not prevent another writer from
//! replacing directory entries or modifying an inode through a hard-link alias.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File as StdFile;
use std::io::{Read, Write};
use std::ops::Bound::{Excluded, Unbounded};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration as StdDuration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::Cx;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use fastmcp_core::crypto::{SHA256_DIGEST_BYTES, Sha256Digest, sha256_bounded};
use fastmcp_core::{McpError, McpResult};
use fastmcp_protocol::{
    FinalTaskId, FinalTaskStatus, Task as FinalTask, TaskInputResponses as FinalTaskInputResponses,
    TaskStatusNotification as FinalTaskStatusNotification, TaskTimestamp as FinalTaskTimestamp,
};
use serde::{Deserialize, Serialize};

use super::{
    DEFAULT_IN_MEMORY_FINAL_TASKS, FinalTaskAcceptedInputClaim, FinalTaskAccessMetadata,
    FinalTaskExecutionBudget, FinalTaskExecutionLimits, FinalTaskInitialWorkClaim,
    FinalTaskOperation, FinalTaskRetentionDeadline, FinalTaskSnapshot, FinalTaskStore,
    FinalTaskWorkDescriptor, InMemoryFinalTaskInputKeyHistory, InMemoryFinalTaskState,
    InMemoryFinalTaskStore, InMemoryTaskRetentionEntry, MAX_IN_MEMORY_FINAL_TASK_INPUT_KEY_BYTES,
    MAX_IN_MEMORY_FINAL_TASK_INPUT_KEYS, TaskOperatorHandle, TaskRetentionAuditPage,
    TaskRetentionPolicy, TaskRetentionReason, TaskRetentionReceipt, TaskRetentionReclamation,
    ensure_final_task_notification_matches_task, final_task_notification, final_task_timestamp,
    next_in_memory_final_task_generation, prepare_in_memory_final_task_payload_charge,
    reclaim_expired_in_memory_final_tasks, record_task_state_change, stamp_in_memory_final_task,
    validate_final_task_storage_shape,
};

const STATE_FILE_NAME: &str = "state.v1.json";
const STATE_TMP_PREFIX: &str = "state.v1.tmp.";
const LOCK_FILE_NAME: &str = "tasks.lock";
const ENVELOPE_MAGIC: &str = "FASTMCP_FINAL_TASKS_V1";
const ENVELOPE_FORMAT_VERSION: u32 = 1;
const MAX_STALE_TMP_CLEANUP: usize = 1024;
// Upper bound on the encoded on-disk snapshot file (2x hard payload limit + envelope headroom).
const HARD_MAX_STATE_FILE_BYTES: usize = 256 * 1024 * 1024;
const STATE_FILE_OVERHEAD_BYTES: usize = 4 * 1024 * 1024;

/// Only failures before replacement is attempted prove the old file is intact.
#[derive(Debug)]
enum SnapshotCommitFailure {
    Uncommitted(McpError),
    Indeterminate(McpError),
}

impl SnapshotCommitFailure {
    fn into_error(self) -> McpError {
        match self {
            Self::Uncommitted(error) | Self::Indeterminate(error) => error,
        }
    }
}

impl From<McpError> for SnapshotCommitFailure {
    fn from(error: McpError) -> Self {
        Self::Uncommitted(error)
    }
}

fn quarantined_store_error() -> McpError {
    McpError::internal_error(
        "Durable task store commit is uncertain; drop and reopen the store before using Tasks",
    )
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SnapshotCommitFault {
    BeforeStage,
    BeforeRename,
    RenameUncertain,
    AfterRename,
    ExitBeforeRename,
    ExitAfterRename,
}

/// One bounded page of retained Tasks whose original registration is unavailable.
///
/// This is a trusted embedding inventory, not an MCP `tasks/list` response or an
/// authorization grant. Snapshots contain retained Task payloads and owner
/// metadata for explicit review through [`crate::Server::reauthorize_file_task`].
/// Each snapshot preserves the store's exact CAS and creation generations.
///
/// A page can be empty with a continuation: live registrations and expired
/// records consume the inspection budget without being returned. Keep reading
/// while [`Self::next_after`] is present, even when [`Self::snapshots`] is empty.
/// Pages observe current state independently; concurrent insertions or changed
/// registrations before the cursor require another scan from the beginning.
/// Review never reserves a record, so its snapshot can become stale before
/// reauthorization and the existing CAS must still succeed.
#[derive(Clone)]
pub struct FileTaskReauthorizationPage {
    snapshots: Vec<FinalTaskSnapshot>,
    next_after: Option<FinalTaskId>,
    inspected_records: usize,
    retained_payload_bytes: usize,
}

impl std::fmt::Debug for FileTaskReauthorizationPage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileTaskReauthorizationPage")
            .field("snapshot_count", &self.snapshots.len())
            .field("has_more", &self.next_after.is_some())
            .field("inspected_records", &self.inspected_records)
            .field("retained_payload_bytes", &self.retained_payload_bytes)
            .finish()
    }
}

impl FileTaskReauthorizationPage {
    /// Exact retained snapshots requiring an explicit registration decision.
    #[must_use]
    pub fn snapshots(&self) -> &[FinalTaskSnapshot] {
        &self.snapshots
    }

    /// Exclusive task-ID cursor for the next page, including after empty pages.
    #[must_use]
    pub fn next_after(&self) -> Option<&FinalTaskId> {
        self.next_after.as_ref()
    }

    /// Number of original-operation records inspected, including skipped records.
    #[must_use]
    pub const fn inspected_records(&self) -> usize {
        self.inspected_records
    }

    /// Conservative compact-JSON payload charge for the returned snapshots.
    ///
    /// The store's charge includes other retained copies such as notifications
    /// and work descriptors; it therefore bounds returned encoded payloads but
    /// is not a measurement of decoded heap allocation.
    #[must_use]
    pub const fn retained_payload_bytes(&self) -> usize {
        self.retained_payload_bytes
    }
}

/// Configuration for opening a durable [`FileFinalTaskStore`].
#[derive(Clone, Debug)]
pub struct FileFinalTaskStoreConfig {
    /// Maximum number of retained tasks.
    pub max_tasks: usize,
    /// Maximum aggregate compact-JSON payload bytes across retained tasks.
    pub max_payload_bytes: usize,
    /// Optional per-principal retained task count ceiling.
    pub max_tasks_per_owner: Option<usize>,
    /// Optional per-principal retained payload byte ceiling.
    pub max_payload_bytes_per_owner: Option<usize>,
    /// Optional shared active handoff concurrency limit.
    pub max_active_tasks: Option<usize>,
    /// Optional per-principal active handoff concurrency limit.
    pub max_active_tasks_per_owner: Option<usize>,
    /// Immutable finite execution policy for newly admitted tasks. Both
    /// limits must be at least one millisecond for the on-disk representation.
    pub execution_limits: FinalTaskExecutionLimits,
    /// Immutable retention administration journal policy.
    pub retention_policy: TaskRetentionPolicy,
}

impl Default for FileFinalTaskStoreConfig {
    fn default() -> Self {
        Self {
            max_tasks: DEFAULT_IN_MEMORY_FINAL_TASKS,
            max_payload_bytes: InMemoryFinalTaskStore::DEFAULT_MAX_PAYLOAD_BYTES,
            max_tasks_per_owner: None,
            max_payload_bytes_per_owner: None,
            max_active_tasks: None,
            max_active_tasks_per_owner: None,
            execution_limits: FinalTaskExecutionLimits::default(),
            retention_policy: TaskRetentionPolicy::default(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableStoreEnvelopeV1 {
    magic: String,
    format_version: u32,
    payload_sha256_hex: String,
    payload_json: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableStoreStateV1 {
    saved_at_unix_ms: u64,
    next_generation: u64,
    next_dispatch_fence: u64,
    retention_next_sequence: u64,
    tasks: Vec<DurableTaskRecordV1>,
    retention_entries: Vec<DurableRetentionEntryV1>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableTaskRecordV1 {
    task_id: String,
    task: FinalTask,
    latest_notification: FinalTaskStatusNotification,
    generation: u64,
    creation_generation: u64,
    authenticated_principal_hex: Option<String>,
    original_operation_tool_name: Option<String>,
    work_descriptor: Option<serde_json::Value>,
    initial_work: Option<serde_json::Value>,
    accepted_inputs: Option<FinalTaskInputResponses>,
    input_key_history: Vec<String>,
    cancellation_requested: bool,
    had_active_lease: bool,
    remaining_retention_ms: Option<u64>,
    execution_remaining_total_ms: u64,
    execution_attempts: u32,
    execution_total_limit_ms: u64,
    execution_attempt_limit_ms: u64,
    execution_max_attempts: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableRetentionEntryV1 {
    sequence: u64,
    task_id: String,
    generation: u64,
    reason: DurableRetentionReasonV1,
    released_payload_bytes: usize,
    remaining_lifetime_ms: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DurableRetentionReasonV1 {
    RetentionPolicy,
    OperatorRequest,
    SubjectRemoved,
}

impl From<TaskRetentionReason> for DurableRetentionReasonV1 {
    fn from(reason: TaskRetentionReason) -> Self {
        match reason {
            TaskRetentionReason::RetentionPolicy => Self::RetentionPolicy,
            TaskRetentionReason::OperatorRequest => Self::OperatorRequest,
            TaskRetentionReason::SubjectRemoved => Self::SubjectRemoved,
        }
    }
}

impl From<DurableRetentionReasonV1> for TaskRetentionReason {
    fn from(reason: DurableRetentionReasonV1) -> Self {
        match reason {
            DurableRetentionReasonV1::RetentionPolicy => Self::RetentionPolicy,
            DurableRetentionReasonV1::OperatorRequest => Self::OperatorRequest,
            DurableRetentionReasonV1::SubjectRemoved => Self::SubjectRemoved,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DurableMutationFingerprint {
    next_generation: u64,
    next_dispatch_fence: u64,
    retention_next_sequence: u64,
    task_count: usize,
    initial_work_count: usize,
    accepted_inputs_count: usize,
    cancellation_count: usize,
    lease_count: usize,
    elected_lease_count: usize,
    total_execution_attempts: u64,
    total_payload_bytes: usize,
    input_key_history_total: usize,
    retention_entry_count: usize,
}

impl DurableMutationFingerprint {
    fn capture(state: &InMemoryFinalTaskState) -> Self {
        let elected_lease_count = state
            .handoff_leases
            .values()
            .filter(|lease| lease.dispatch_elected)
            .count();
        let total_execution_attempts = state
            .execution_budgets
            .values()
            .map(|budget| u64::from(budget.attempts()))
            .sum();
        let input_key_history_total = state
            .input_key_history
            .values()
            .map(|history| history.keys.len())
            .sum();
        Self {
            next_generation: state.next_generation,
            next_dispatch_fence: state.next_dispatch_fence,
            retention_next_sequence: state.retention_journal.next_sequence,
            task_count: state.tasks.len(),
            initial_work_count: state.initial_work.len(),
            accepted_inputs_count: state.accepted_inputs.len(),
            cancellation_count: state.cancellation_requests.len(),
            lease_count: state.handoff_leases.len(),
            elected_lease_count,
            total_execution_attempts,
            total_payload_bytes: state.payload_accounting.total,
            input_key_history_total,
            retention_entry_count: state.retention_journal.entries.len(),
        }
    }
}

/// Read operations only mutate persisted state through expiry maintenance.
/// Generation allocation fences lease/cancellation transitions; the three
/// counts cover removals that do not allocate a generation. Lease heartbeat
/// deadlines are process-local and are intentionally absent from the snapshot.
/// Keep the maintenance check constant-time without cloning retained payloads.
#[derive(Clone, Copy, PartialEq, Eq)]
struct DurableMaintenanceFingerprint {
    next_generation: u64,
    task_count: usize,
    lease_count: usize,
    retention_entry_count: usize,
}

impl DurableMaintenanceFingerprint {
    fn capture(state: &InMemoryFinalTaskState) -> Self {
        Self {
            next_generation: state.next_generation,
            task_count: state.tasks.len(),
            lease_count: state.handoff_leases.len(),
            retention_entry_count: state.retention_journal.entries.len(),
        }
    }
}

/// Crash-safe, capability-relative filesystem-backed [`FinalTaskStore`].
///
/// Wraps the full [`InMemoryFinalTaskStore`] state machine and persists every
/// committed state mutation atomically to `<store_dir>/state.v1.json` with a
/// SHA-256 integrity envelope under an exclusive advisory directory lock.
pub struct FileFinalTaskStore {
    inner: InMemoryFinalTaskStore,
    dir: Dir,
    // Held open for the lifetime of the store to retain the exclusive advisory lock.
    _lock_file: StdFile,
    // Serializes authoritative reads and commits; always locked BEFORE inner.state.
    // Once true, no Task authority may escape until this store is dropped.
    tx_lock: Mutex<bool>,
    // Retains persisted original tool names across restarts for audit/inspection
    // (since live `FinalTaskOperation` holds a process-local `Weak<()>`).
    persisted_tool_names: Mutex<BTreeMap<FinalTaskId, String>>,
    unix_ms_clock: Arc<dyn Fn() -> McpResult<u64> + Send + Sync>,
    // Updated only after a durable commit or loading the committed snapshot.
    // The transaction lock serializes every comparison and update.
    last_committed_unix_ms: AtomicU64,
    max_state_file_bytes: usize,
    write_seq: AtomicU64,
    recovered_stale_tmp_files_cleaned: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    persist_fault: Mutex<Option<SnapshotCommitFault>>,
}

impl Drop for FileFinalTaskStore {
    fn drop(&mut self) {
        // Explicitly release the exclusive advisory lock on clean owner drop so
        // an immediate reopen in a multithreaded process cannot observe a
        // transient WouldBlock if another thread is mid-fork()/execve() holding
        // a pre-exec O_CLOEXEC duplicate of the same open file description.
        // Never unlock if this handle was inherited across fork() without exec.
        if self.inner.process.verify().is_ok() {
            let _ = self._lock_file.unlock();
        }
    }
}

impl FileFinalTaskStore {
    /// Maximum original-operation records inspected by one inventory page.
    pub const MAX_REAUTHORIZATION_PAGE_SIZE: usize = 64;

    /// Maximum conservative retained-payload charge cloned by one inventory page.
    /// Every individually admitted Task fits this bound, including its separate
    /// notification, descriptor, accepted input, and input-history charges.
    pub const MAX_REAUTHORIZATION_PAGE_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;

    /// Opens (or initializes if empty) a durable task store in `dir_path` using
    /// default capacity, execution, and retention limits.
    pub fn open(dir_path: impl AsRef<Path>) -> McpResult<Self> {
        Self::open_with_config(dir_path, FileFinalTaskStoreConfig::default())
    }

    /// Opens (or initializes if empty) a durable task store in `dir_path` with
    /// explicit bounds and policies.
    pub fn open_with_config(
        dir_path: impl AsRef<Path>,
        config: FileFinalTaskStoreConfig,
    ) -> McpResult<Self> {
        Self::open_with_clocks(
            dir_path,
            config,
            Arc::new(Instant::now),
            Arc::new(final_task_timestamp),
            Arc::new(system_unix_ms),
        )
    }

    /// Opens (or initializes if empty) a durable task store directly beneath a
    /// caller-owned [`cap_std::fs::Dir`] capability, eliminating the ambient
    /// path-check-to-open TOCTOU window (`FND-07`).
    ///
    /// Fails closed on non-Unix targets where directory `fsync` durability
    /// semantics are not verified.
    pub fn open_in_dir(dir: Dir, config: FileFinalTaskStoreConfig) -> McpResult<Self> {
        Self::open_in_dir_with_clocks(
            dir,
            config,
            Arc::new(Instant::now),
            Arc::new(final_task_timestamp),
            Arc::new(system_unix_ms),
        )
    }

    /// Opens a durable task store beneath a caller-owned [`cap_std::fs::Dir`]
    /// capability with explicit monotonic, wire-timestamp, and wall-clock
    /// millisecond authorities (useful for deterministic tests).
    pub fn open_in_dir_with_clocks(
        dir: Dir,
        config: FileFinalTaskStoreConfig,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
        wall_clock: Arc<dyn Fn() -> McpResult<FinalTaskTimestamp> + Send + Sync>,
        unix_ms_clock: Arc<dyn Fn() -> McpResult<u64> + Send + Sync>,
    ) -> McpResult<Self> {
        ensure_supported_durability_platform()?;

        if config.execution_limits.total_runtime().as_millis() == 0
            || config.execution_limits.attempt_runtime().as_millis() == 0
        {
            return Err(McpError::invalid_params(
                "Durable task execution limits must each be at least one millisecond",
            ));
        }
        let mut inner = InMemoryFinalTaskStore::with_clock_payload_and_execution_limits(
            config.max_tasks,
            config.max_payload_bytes,
            config.execution_limits,
            clock,
        )?
        .with_wall_clock(wall_clock)?
        .with_retention_policy(config.retention_policy)?;

        if let (Some(tasks_per_owner), Some(bytes_per_owner)) = (
            config.max_tasks_per_owner,
            config.max_payload_bytes_per_owner,
        ) {
            inner = inner.with_owner_capacity(tasks_per_owner, bytes_per_owner)?;
        } else if config.max_tasks_per_owner.is_some()
            || config.max_payload_bytes_per_owner.is_some()
        {
            return Err(McpError::invalid_params(
                "FileFinalTaskStore requires both max_tasks_per_owner and max_payload_bytes_per_owner when configuring owner capacity",
            ));
        }

        if let (Some(max_active), Some(max_active_per_owner)) =
            (config.max_active_tasks, config.max_active_tasks_per_owner)
        {
            inner = inner.with_execution_capacity(max_active, max_active_per_owner)?;
        } else if config.max_active_tasks.is_some() || config.max_active_tasks_per_owner.is_some() {
            return Err(McpError::invalid_params(
                "FileFinalTaskStore requires both max_active_tasks and max_active_tasks_per_owner when configuring execution capacity",
            ));
        }

        let lock_file = acquire_exclusive_lock(&dir)?;
        let max_state_file_bytes = config
            .max_payload_bytes
            .saturating_mul(2)
            .saturating_add(STATE_FILE_OVERHEAD_BYTES)
            .min(HARD_MAX_STATE_FILE_BYTES);

        let store = Self {
            inner,
            dir,
            _lock_file: lock_file,
            tx_lock: Mutex::new(false),
            persisted_tool_names: Mutex::new(BTreeMap::new()),
            unix_ms_clock,
            last_committed_unix_ms: AtomicU64::new(0),
            max_state_file_bytes,
            write_seq: AtomicU64::new(0),
            recovered_stale_tmp_files_cleaned: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            persist_fault: Mutex::new(None),
        };

        store.recover_from_disk()?;
        Ok(store)
    }

    /// Opens a durable task store with explicit monotonic, wire-timestamp, and
    /// wall-clock millisecond authorities (useful for deterministic tests).
    ///
    /// Fails closed on non-Unix targets where directory `fsync` durability
    /// semantics are not verified.
    pub fn open_with_clocks(
        dir_path: impl AsRef<Path>,
        config: FileFinalTaskStoreConfig,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
        wall_clock: Arc<dyn Fn() -> McpResult<FinalTaskTimestamp> + Send + Sync>,
        unix_ms_clock: Arc<dyn Fn() -> McpResult<u64> + Send + Sync>,
    ) -> McpResult<Self> {
        ensure_supported_durability_platform()?;

        let path = dir_path.as_ref();
        ensure_non_symlink_directory(path)?;
        let dir = Dir::open_ambient_dir(path, ambient_authority()).map_err(|_| {
            McpError::invalid_request("Could not open durable task store directory")
        })?;

        Self::open_in_dir_with_clocks(dir, config, clock, wall_clock, unix_ms_clock)
    }

    /// Number of stale `state.v1.tmp.*` staging files cleaned up during open/recovery.
    #[must_use]
    pub fn recovered_stale_tmp_files_cleaned(&self) -> usize {
        self.recovered_stale_tmp_files_cleaned
            .load(AtomicOrdering::Acquire)
    }

    /// Returns the last-known retained task count without performing maintenance.
    /// This aggregate remains available during quarantine and is not evidence
    /// that a Task is readable or that its last transition is durable.
    #[must_use]
    pub fn task_count(&self) -> usize {
        self.inner.process.assert_current();
        let _transaction = self
            .tx_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tasks
            .len()
    }

    /// Returns the configured maximum retained task count.
    #[must_use]
    pub const fn max_tasks(&self) -> usize {
        self.inner.max_tasks()
    }

    /// Returns the configured compact-JSON payload capacity.
    #[must_use]
    pub fn max_payload_bytes(&self) -> usize {
        self.inner.max_payload_bytes()
    }

    /// Returns last-known retained compact-JSON payload bytes without maintenance.
    /// Like the operator gauges, this remains an observation during quarantine.
    #[must_use]
    pub fn retained_payload_bytes(&self) -> usize {
        self.inner.process.assert_current();
        let _transaction = self
            .tx_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .payload_accounting
            .total
    }

    /// Returns the latest durably recorded notification for one retained task.
    #[must_use]
    pub fn latest_notification(
        &self,
        task_id: &FinalTaskId,
    ) -> Option<FinalTaskStatusNotification> {
        self.read_healthy(|inner| {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (now, timestamp) = inner.sample_clocks()?;
            reclaim_expired_in_memory_final_tasks(&mut state, now, &timestamp);
            Ok(state.latest_notifications.get(task_id).cloned())
        })
        .ok()
        .flatten()
    }

    /// Returns the persisted original tool name recorded for a task (including
    /// across restarts, when the process-local `FinalTaskOperation` registration
    /// weak handle is no longer present).
    pub fn persisted_original_operation_tool_name(
        &self,
        task_id: &FinalTaskId,
    ) -> McpResult<Option<String>> {
        let _transaction = self.healthy_transaction()?;
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(op) = state.original_operations.get(task_id) {
            return Ok(Some(op.tool_name().to_owned()));
        }
        if !state.tasks.contains_key(task_id) {
            return Ok(None);
        }
        drop(state);
        Ok(self
            .persisted_tool_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(task_id)
            .cloned())
    }

    /// Inventories retained Tasks requiring original-operation reauthorization.
    ///
    /// This trusted embedding API returns exact snapshots in ascending task-ID
    /// order. It includes pending-input, terminal, execution-exhausted, and
    /// otherwise blocked Tasks; runnable worker indexes are not used. Tasks
    /// without an original operation, with a live registration, or whose
    /// retention has expired are omitted. Quarantined or inherited stores fail
    /// before exposing any record. Reading performs no maintenance or grant.
    ///
    /// `limit` must be in `1..=Self::MAX_REAUTHORIZATION_PAGE_SIZE` and bounds
    /// inspected records, not just returned snapshots. The payload ceiling can
    /// shorten a page further without consuming the next eligible record.
    /// Follow [`FileTaskReauthorizationPage::next_after`] until it is absent,
    /// including after empty pages. The cursor is an exclusive seek position,
    /// not a snapshot or authority token. Each returned snapshot must still pass
    /// [`crate::Server::reauthorize_file_task`]'s current-registration and CAS
    /// checks after the application has reviewed its owner and retained work.
    pub fn reauthorization_page(
        &self,
        after_task_id: Option<&FinalTaskId>,
        limit: usize,
    ) -> McpResult<FileTaskReauthorizationPage> {
        let _transaction = self.healthy_transaction()?;
        if !(1..=Self::MAX_REAUTHORIZATION_PAGE_SIZE).contains(&limit) {
            return Err(McpError::invalid_params(
                "Task reauthorization inventory page size is out of bounds",
            ));
        }
        let now = self.inner.sample_clock()?;
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut candidates = state
            .original_operations
            .range::<FinalTaskId, _>((after_task_id.map_or(Unbounded, Excluded), Unbounded))
            .peekable();
        let mut page = FileTaskReauthorizationPage {
            snapshots: Vec::new(),
            next_after: None,
            inspected_records: 0,
            retained_payload_bytes: 0,
        };
        let mut last_inspected = None;
        while page.inspected_records < limit {
            let Some((task_id, operation)) = candidates.next() else {
                break;
            };
            page.inspected_records += 1;
            if operation.is_registered()
                || state
                    .expires_at
                    .get(task_id)
                    .is_some_and(|deadline| *deadline <= now)
            {
                last_inspected = Some(task_id);
                continue;
            }
            let charge = state
                .payload_accounting
                .records
                .get(task_id)
                .ok_or_else(|| {
                    McpError::internal_error("Task reauthorization inventory lost a payload charge")
                })?;
            if charge.total > Self::MAX_REAUTHORIZATION_PAGE_PAYLOAD_BYTES {
                // A future per-Task limit change must not silently make a
                // retained record undiscoverable or cause an empty-page loop.
                return Err(McpError::internal_error(
                    "Task exceeds the reauthorization inventory payload ceiling",
                ));
            }
            let remaining =
                Self::MAX_REAUTHORIZATION_PAGE_PAYLOAD_BYTES - page.retained_payload_bytes;
            if charge.total > remaining {
                // This eligible record was inspected but not consumed. Resume
                // after the previous record so the next page returns it.
                page.next_after = last_inspected.cloned();
                return Ok(page);
            }
            page.snapshots
                .push(super::committed_in_memory_final_task_snapshot(
                    &state, task_id,
                )?);
            page.retained_payload_bytes += charge.total;
            last_inspected = Some(task_id);
        }
        if candidates.peek().is_some() {
            page.next_after = last_inspected.cloned();
        }
        Ok(page)
    }

    /// Binds one explicitly reviewed recovered record to a live registration.
    /// Only the server's trusted embedding API can supply that registration;
    /// neither persisted names nor MCP requests can invoke this transition.
    pub(crate) fn reauthorize_recovered_operation(
        &self,
        expected: &FinalTaskSnapshot,
        operation: FinalTaskOperation,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let task_id = &expected.task().base().task_id;
            let now = inner.sample_clock()?;
            if !state.tasks.contains_key(task_id)
                || state.handoff_leases.contains_key(task_id)
                || state.expires_at.get(task_id).is_some_and(|deadline| *deadline <= now)
            {
                return Ok(None);
            }
            let current = super::committed_in_memory_final_task_snapshot(&state, task_id)?;
            if current.generation() != expected.generation()
                || current.creation_generation() != expected.creation_generation()
                || current.authenticated_principal() != expected.authenticated_principal()
                || current.original_operation() != expected.original_operation()
                || !super::final_tasks_match_exactly(current.task(), expected.task())?
            {
                return Ok(None);
            }
            let Some(original) = current.original_operation() else {
                return Err(McpError::invalid_params(
                    "Recovered Task has no original tool operation to reauthorize",
                ));
            };
            if original.is_registered()
                || !operation.is_registered()
                || original.tool_name() != operation.tool_name()
            {
                return Err(McpError::invalid_params(
                    "Recovered Task reauthorization requires its unavailable original tool and a live matching registration",
                ));
            }
            if let FinalTask::Completed { result, .. } = current.task() {
                operation.validate_completed_result(result)?;
            }
            // The name and representation size are unchanged, so the retained
            // operation has the same quota charge. Advance generation to fence
            // every snapshot and pending claim from before reauthorization.
            let generation = next_in_memory_final_task_generation(&mut state)?;
            state.original_operations.insert(task_id.clone(), operation);
            state.generations.insert(task_id.clone(), generation);
            state.refresh_execution_expiry(task_id);
            super::committed_in_memory_final_task_snapshot(&state, task_id).map(Some)
        })
    }

    /// Returns an aggregate operator observation handle for this store.
    /// A captured handle reports last-known process gauges even during quarantine;
    /// it cannot authorize Task access or prove a snapshot was durably committed.
    #[must_use]
    pub fn operator_handle(&self) -> TaskOperatorHandle {
        self.inner.operator_handle()
    }

    #[cfg(test)]
    pub(crate) fn set_fail_next_persist(&self, fail: bool) {
        *self.persist_fault.lock().unwrap() = fail.then_some(SnapshotCommitFault::BeforeStage);
    }

    /// The guard stays held until the caller finishes using the inner store.
    /// A waiter must check quarantine after acquiring the lock, not just before.
    fn healthy_transaction(&self) -> McpResult<MutexGuard<'_, bool>> {
        self.inner.process.verify()?;
        let transaction = self.tx_lock.lock().map_err(|_| quarantined_store_error())?;
        if *transaction {
            return Err(quarantined_store_error());
        }
        Ok(transaction)
    }

    fn read_healthy<T>(
        &self,
        read: impl FnOnce(&InMemoryFinalTaskStore) -> McpResult<T>,
    ) -> McpResult<T> {
        let mut transaction = self.healthy_transaction()?;
        let before = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            DurableMaintenanceFingerprint::capture(&state)
        };
        // A read may perform expiry maintenance before discovering that its
        // requested Task is absent. Inspect and commit maintenance on both
        // success and error paths; no result may expose an uncommitted version.
        let result = read(&self.inner);
        // Application clocks can change process identity. An inherited store
        // must not reacquire state even when the inner read returned an error.
        self.inner.process.verify()?;
        let prepared = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if DurableMaintenanceFingerprint::capture(&state) == before {
                return result;
            }
            self.prepare_durable_snapshot(&state)
        };
        let (snapshot, live_tool_names) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                *transaction = true;
                return Err(error);
            }
        };
        if let Err(error) = self.write_snapshot_atomically(&snapshot) {
            // Unlike explicit mutations, polling retains no full-state backup.
            // Even a known pre-rename failure must hide the uncommitted state
            // until reopen reconstructs the last durable snapshot.
            *transaction = true;
            return Err(error.into_error());
        }
        *self
            .persisted_tool_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = live_tool_names;
        result
    }

    fn prepare_durable_snapshot(
        &self,
        state: &InMemoryFinalTaskState,
    ) -> McpResult<(DurableStoreStateV1, BTreeMap<FinalTaskId, String>)> {
        let saved_at_unix_ms = (self.unix_ms_clock)()?;
        // Pair the earlier wall stamp with the later remaining-time sample.
        // sample_clock also rechecks process custody after that callback.
        let now = self.inner.sample_clock()?;
        let tool_names = self
            .persisted_tool_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let snapshot = encode_durable_state(state, &tool_names, now, saved_at_unix_ms)?;
        // Prepare surviving metadata before the file commit. The published map
        // comes from the same records as the snapshot, including removals made
        // by read-side retention maintenance.
        let live_tool_names = snapshot
            .tasks
            .iter()
            .filter_map(|record| {
                record
                    .original_operation_tool_name
                    .as_ref()
                    .map(|name| (record.task.base().task_id.clone(), name.clone()))
            })
            .collect();
        Ok((snapshot, live_tool_names))
    }

    fn restore_uncommitted_state(&self, backup: InMemoryFinalTaskState) -> McpResult<()> {
        // Snapshot preparation also calls application clocks. If custody was
        // lost there, rollback must refuse before touching an inherited lock.
        self.inner.process.verify()?;
        let failed_state = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *state, backup)
        };
        // Permit drops must not run under the state lock.
        drop(failed_state);
        Ok(())
    }

    /// Commits a mutation, rolling back only when replacement was never attempted.
    /// An uncertain replacement quarantines every authoritative store operation.
    fn run_durable_mutation<T>(
        &self,
        op: impl FnOnce(&InMemoryFinalTaskStore) -> McpResult<T>,
    ) -> McpResult<T> {
        let mut transaction = self.healthy_transaction()?;

        let (backup_state, before_fp) = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.clone(), DurableMutationFingerprint::capture(&state))
        };

        let result = op(&self.inner);
        // Match the read-side boundary: a callback can lose process custody
        // on either outcome, before fingerprinting or rollback reacquires state.
        self.inner.process.verify()?;
        let outcome = match result {
            Ok(value) => value,
            Err(error) => {
                self.restore_uncommitted_state(backup_state)?;
                return Err(error);
            }
        };

        let prepared = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let after_fp = DurableMutationFingerprint::capture(&state);
            if after_fp == before_fp {
                Ok(None)
            } else {
                self.prepare_durable_snapshot(&state).map(Some)
            }
        };
        let maybe_snapshot = match prepared {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.restore_uncommitted_state(backup_state)?;
                return Err(error);
            }
        };

        if let Some((snapshot, live_tool_names)) = maybe_snapshot {
            if let Err(persist_error) = self.write_snapshot_atomically(&snapshot) {
                return match persist_error {
                    SnapshotCommitFailure::Uncommitted(error) => {
                        self.restore_uncommitted_state(backup_state)?;
                        Err(error)
                    }
                    SnapshotCommitFailure::Indeterminate(error) => {
                        // The replacement may be durable. Never expose an older
                        // generation or let a later write overwrite it as absent.
                        *transaction = true;
                        drop(backup_state);
                        Err(error)
                    }
                };
            }
            *self
                .persisted_tool_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = live_tool_names;
        }

        // Drop backup outside `inner.state` lock so any released permit drops cleanly.
        drop(backup_state);
        Ok(outcome)
    }

    fn write_snapshot_atomically(
        &self,
        state: &DurableStoreStateV1,
    ) -> Result<(), SnapshotCommitFailure> {
        if state.saved_at_unix_ms < self.last_committed_unix_ms.load(AtomicOrdering::Relaxed) {
            return Err(McpError::internal_error(
                "Durable task store wall clock precedes its committed snapshot",
            )
            .into());
        }

        #[cfg(test)]
        let fault = self.persist_fault.lock().unwrap().take();
        #[cfg(test)]
        if fault == Some(SnapshotCommitFault::BeforeStage) {
            return Err(McpError::internal_error(
                "Injected durable task store persistence failure",
            )
            .into());
        }

        let payload_json = serde_json::to_string(state).map_err(|_| {
            McpError::internal_error("Could not serialize durable task store payload")
        })?;
        let digest =
            sha256_bounded(payload_json.as_bytes(), self.max_state_file_bytes).map_err(|_| {
                McpError::invalid_params("Durable task store payload exceeds maximum on-disk bound")
            })?;
        let envelope = DurableStoreEnvelopeV1 {
            magic: ENVELOPE_MAGIC.to_owned(),
            format_version: ENVELOPE_FORMAT_VERSION,
            payload_sha256_hex: encode_hex_lower(digest.as_bytes()),
            payload_json,
        };
        let envelope_bytes = serde_json::to_vec(&envelope).map_err(|_| {
            McpError::internal_error("Could not serialize durable task store envelope")
        })?;
        if envelope_bytes.len() > self.max_state_file_bytes {
            return Err(McpError::invalid_params(
                "Durable task store snapshot exceeds maximum on-disk file bound",
            )
            .into());
        }

        let seq = self.write_seq.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_name = format!("{STATE_TMP_PREFIX}{}.{seq}", std::process::id());

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }

        let mut tmp_file = self.dir.open_with(&tmp_name, &opts).map_err(|_| {
            McpError::internal_error("Could not stage durable task store snapshot file")
        })?;

        let write_result = (|| -> std::io::Result<()> {
            tmp_file.write_all(&envelope_bytes)?;
            tmp_file.flush()?;
            tmp_file.sync_all()?;
            Ok(())
        })();

        drop(tmp_file);
        if write_result.is_err() {
            let _ = self.dir.remove_file(&tmp_name);
            return Err(McpError::internal_error(
                "Failed writing and syncing durable task store snapshot",
            )
            .into());
        }

        #[cfg(test)]
        if fault == Some(SnapshotCommitFault::ExitBeforeRename) {
            std::process::exit(71);
        }
        #[cfg(test)]
        if fault == Some(SnapshotCommitFault::BeforeRename) {
            let _ = self.dir.remove_file(&tmp_name);
            return Err(McpError::internal_error(
                "Injected failure before durable task snapshot replacement",
            )
            .into());
        }

        let replace = || self.dir.rename(&tmp_name, &self.dir, STATE_FILE_NAME);
        #[cfg(test)]
        let replace = || {
            if fault == Some(SnapshotCommitFault::RenameUncertain) {
                Err(std::io::Error::other("injected rename failure"))
            } else {
                replace()
            }
        };
        if replace().is_err() {
            let _ = self.dir.remove_file(&tmp_name);
            // A failed replacement syscall can have an uncertain outcome.
            // The staging-file cleanup does not establish that no rename occurred.
            return Err(SnapshotCommitFailure::Indeterminate(
                quarantined_store_error(),
            ));
        }

        #[cfg(test)]
        if fault == Some(SnapshotCommitFault::ExitAfterRename) {
            std::process::exit(72);
        }
        #[cfg(test)]
        if fault == Some(SnapshotCommitFault::AfterRename) {
            return Err(SnapshotCommitFailure::Indeterminate(
                quarantined_store_error(),
            ));
        }
        sync_directory(&self.dir)
            .map_err(|_| SnapshotCommitFailure::Indeterminate(quarantined_store_error()))?;
        self.last_committed_unix_ms
            .store(state.saved_at_unix_ms, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn collect_stale_tmp_files(&self) -> McpResult<Vec<String>> {
        let entries = self.dir.entries().map_err(|_| {
            McpError::internal_error(
                "Could not scan durable task store directory for stale staging files",
            )
        })?;
        let mut stale_names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| {
                McpError::internal_error("Could not read durable task store directory entry")
            })?;
            let file_name = entry.file_name();
            let raw_bytes = file_name.as_encoded_bytes();
            if !raw_bytes.starts_with(STATE_TMP_PREFIX.as_bytes()) {
                continue;
            }
            let Some(name_str) = file_name.to_str() else {
                return Err(McpError::invalid_request(
                    "Durable task store contains a non-UTF-8 staging filename",
                ));
            };
            if stale_names.len() >= MAX_STALE_TMP_CLEANUP {
                return Err(McpError::invalid_request(
                    "Durable task store contains more stale staging files than the bounded recovery limit",
                ));
            }
            let meta = self.dir.symlink_metadata(name_str).map_err(|_| {
                McpError::internal_error("Could not inspect durable task store staging entry")
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(McpError::invalid_request(
                    "Durable task store staging entry must be a regular file, not a symlink or directory",
                ));
            }
            stale_names.push(name_str.to_owned());
        }
        stale_names.sort();
        Ok(stale_names)
    }

    fn remove_stale_tmp_files(&self, stale_names: &[String]) -> McpResult<usize> {
        for name in stale_names {
            self.dir.remove_file(name).map_err(|_| {
                McpError::internal_error("Could not remove stale durable task store staging file")
            })?;
        }
        if !stale_names.is_empty() {
            sync_directory(&self.dir)?;
        }
        self.recovered_stale_tmp_files_cleaned
            .store(stale_names.len(), AtomicOrdering::Release);
        Ok(stale_names.len())
    }

    fn recover_from_disk(&self) -> McpResult<()> {
        let _transaction = self.healthy_transaction()?;
        let stale_names = self.collect_stale_tmp_files()?;
        // Validate the opened object, not a path checked before open. A FIFO
        // must not block this open before the regular-file check below runs.
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let mut file = match self.dir.open_with(STATE_FILE_NAME, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.remove_stale_tmp_files(&stale_names)?;
                return Ok(());
            }
            Err(_) => {
                return Err(McpError::internal_error(
                    "Could not open durable task store state file",
                ));
            }
        };
        let state_meta = file.metadata().map_err(|_| {
            McpError::internal_error("Could not inspect durable task store state file")
        })?;
        if !state_meta.is_file() {
            return Err(McpError::invalid_request(
                "Durable task store state path must be a regular file",
            ));
        }

        let mut raw = Vec::new();
        let read_limit =
            u64::try_from(self.max_state_file_bytes.saturating_add(1)).unwrap_or(u64::MAX);
        std::io::Read::by_ref(&mut file)
            .take(read_limit)
            .read_to_end(&mut raw)
            .map_err(|_| McpError::internal_error("Could not read durable task store state"))?;
        if raw.len() > self.max_state_file_bytes {
            return Err(McpError::invalid_request(
                "Durable task store state file exceeds maximum admitted size",
            ));
        }

        let envelope: DurableStoreEnvelopeV1 = serde_json::from_slice(&raw).map_err(|_| {
            McpError::invalid_request("Durable task store envelope is corrupt or malformed")
        })?;
        if envelope.magic != ENVELOPE_MAGIC || envelope.format_version != ENVELOPE_FORMAT_VERSION {
            return Err(McpError::invalid_request(
                "Durable task store envelope header or format version is unsupported",
            ));
        }

        let expected_digest = decode_hex_sha256(&envelope.payload_sha256_hex).ok_or_else(|| {
            McpError::invalid_request("Durable task store envelope checksum is malformed")
        })?;
        let actual_digest = sha256_bounded(
            envelope.payload_json.as_bytes(),
            self.max_state_file_bytes,
        )
        .map_err(|_| {
            McpError::invalid_request("Durable task store payload exceeds bounded checksum limit")
        })?;
        if !constant_time_eq_32(expected_digest.as_bytes(), actual_digest.as_bytes()) {
            return Err(McpError::invalid_request(
                "Durable task store SHA-256 integrity check failed",
            ));
        }

        let persisted: DurableStoreStateV1 =
            serde_json::from_str(&envelope.payload_json).map_err(|_| {
                McpError::invalid_request("Durable task store payload failed typed decoding")
            })?;

        let mut needs_rewrite = false;
        let mut recovered_tool_names = BTreeMap::new();

        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (now, timestamp) = self.inner.sample_clocks()?;
            // Anchor reconstructed deadlines before measuring elapsed wall time.
            // Work in the clock callback and later recovery consumes the saved
            // durations; it cannot become fresh time after restart.
            let now_unix_ms = (self.unix_ms_clock)()?;
            self.inner.process.verify()?;
            let elapsed_ms = now_unix_ms
                .checked_sub(persisted.saved_at_unix_ms)
                .ok_or_else(|| {
                    McpError::invalid_request(
                        "Durable task store wall clock precedes its committed snapshot",
                    )
                })?;
            self.last_committed_unix_ms
                .store(persisted.saved_at_unix_ms, AtomicOrdering::Relaxed);

            state.next_generation = persisted.next_generation;
            state.next_dispatch_fence = persisted.next_dispatch_fence;
            state.retention_journal.next_sequence = persisted.retention_next_sequence;

            let mut seen_ids = BTreeSet::new();
            for record in persisted.tasks {
                let task_id = FinalTaskId::parse(record.task_id).map_err(|_| {
                    McpError::invalid_request("Durable task store contains an invalid task ID")
                })?;
                if !seen_ids.insert(task_id.clone()) {
                    return Err(McpError::invalid_request(
                        "Durable task store contains duplicate task IDs",
                    ));
                }
                if record.task.base().task_id != task_id {
                    return Err(McpError::invalid_request(
                        "Durable task store record key disagrees with embedded task ID",
                    ));
                }
                if record.creation_generation == 0
                    || record.generation < record.creation_generation
                    || record.generation > persisted.next_generation
                {
                    return Err(McpError::invalid_request(
                        "Durable task store contains invalid generation ordering",
                    ));
                }

                // Validate the saved budgets before subtracting downtime. Otherwise
                // a missing finite deadline becomes unlimited, and enough downtime
                // can disguise a remaining lifetime larger than the original.
                let valid_retention =
                    match (&record.task.base().ttl_ms, record.remaining_retention_ms) {
                        (Some(ttl), Some(left)) => ttl.try_as_millis().is_ok_and(|ms| left <= ms),
                        (None, None) => true,
                        _ => false,
                    };
                if !valid_retention
                    || record.execution_remaining_total_ms > record.execution_total_limit_ms
                {
                    return Err(McpError::invalid_request(
                        "Durable task remaining lifetime conflicts with its original limits",
                    ));
                }

                // Reclaim tasks whose finite retention TTL elapsed while offline.
                let expires_at = match record.remaining_retention_ms {
                    Some(rem_ms) => {
                        let left_ms = rem_ms.saturating_sub(elapsed_ms);
                        if left_ms == 0 {
                            needs_rewrite = true;
                            continue;
                        }
                        let deadline = now
                            .checked_add(StdDuration::from_millis(left_ms))
                            .ok_or_else(|| {
                                McpError::invalid_request(
                                    "Durable task retention deadline is not representable",
                                )
                            })?;
                        Some(deadline)
                    }
                    None => None,
                };

                validate_final_task_storage_shape(&record.task)?;
                ensure_final_task_notification_matches_task(
                    &record.task,
                    &record.latest_notification,
                )?;

                let principal = match record.authenticated_principal_hex {
                    Some(hex) => Some(decode_hex_sha256(&hex).ok_or_else(|| {
                        McpError::invalid_request(
                            "Durable task store contains malformed principal digest",
                        )
                    })?),
                    None => None,
                };

                let work_descriptor = record
                    .work_descriptor
                    .map(FinalTaskWorkDescriptor::new)
                    .transpose()?;
                let original_operation = record
                    .original_operation_tool_name
                    .as_deref()
                    .map(FinalTaskOperation::unavailable_after_restart)
                    .transpose()?;
                let mut initial_work = record
                    .initial_work
                    .map(FinalTaskWorkDescriptor::new)
                    .transpose()?;
                let mut accepted_inputs = record.accepted_inputs;

                let mut key_history = InMemoryFinalTaskInputKeyHistory::default();
                for key in record.input_key_history {
                    if key_history.keys.contains(&key) {
                        return Err(McpError::invalid_request(
                            "Durable task input key history contains duplicate key",
                        ));
                    }
                    if key_history.keys.len() >= MAX_IN_MEMORY_FINAL_TASK_INPUT_KEYS {
                        return Err(McpError::invalid_request(
                            "Durable task input key history count exceeds bound",
                        ));
                    }
                    let next_bytes = key_history
                        .key_bytes
                        .checked_add(key.len())
                        .filter(|bytes| *bytes <= MAX_IN_MEMORY_FINAL_TASK_INPUT_KEY_BYTES)
                        .ok_or_else(|| {
                            McpError::invalid_request(
                                "Durable task input key history bytes exceed bound",
                            )
                        })?;
                    key_history.keys.insert(key);
                    key_history.key_bytes = next_bytes;
                }

                let limits = FinalTaskExecutionLimits::new(
                    StdDuration::from_millis(record.execution_total_limit_ms),
                    StdDuration::from_millis(record.execution_attempt_limit_ms),
                    record.execution_max_attempts,
                )?;

                let mut task = record.task;
                let mut notification = record.latest_notification;
                let mut generation = record.generation;
                let mut cancellation_requested = record.cancellation_requested;

                if matches!(
                    task,
                    FinalTask::Completed { .. }
                        | FinalTask::Failed { .. }
                        | FinalTask::Cancelled(_)
                ) && (record.had_active_lease
                    || cancellation_requested
                    || initial_work.is_some()
                    || accepted_inputs.is_some())
                {
                    return Err(McpError::invalid_request(
                        "Durable task store contains active work or lease state on a terminal task",
                    ));
                }

                // Crash recovery:
                // 1. Both nonterminal states accept cancellation intent. A task
                //    waiting for input has no worker to finish that transition.
                //    Terminal records with pending intent were rejected above.
                // 2. Otherwise, if a worker held an active lease when the previous
                //    process exited, advance the task generation so stale fences from
                //    the dead worker can never match, keeping initial_work / accepted_inputs
                //    intact for immediate recovery.
                if cancellation_requested {
                    let mut base = task.base().clone();
                    base.status = FinalTaskStatus::Cancelled;
                    base.status_message = None;
                    task = FinalTask::Cancelled(base);
                    notification = final_task_notification(&task);
                    stamp_in_memory_final_task(&mut task, &mut notification, &timestamp, false);
                    generation = next_in_memory_final_task_generation(&mut state)?;
                    initial_work = None;
                    accepted_inputs = None;
                    cancellation_requested = false;
                    needs_rewrite = true;
                } else if record.had_active_lease {
                    generation = next_in_memory_final_task_generation(&mut state)?;
                    needs_rewrite = true;
                }

                if state.tasks.len() >= self.inner.max_tasks {
                    return Err(McpError::invalid_request(
                        "Durable task store exceeds configured max_tasks capacity",
                    ));
                }

                let accepted_input_bytes = accepted_inputs
                    .as_ref()
                    .map(|inputs| {
                        super::final_task_payload_bytes(
                            inputs,
                            super::MAX_FINAL_TASK_INPUT_BYTES,
                            "accepted inputs",
                        )
                    })
                    .transpose()?
                    .unwrap_or(0);

                let history_opt = (!key_history.keys.is_empty()).then_some(&key_history);
                let payload_charge = prepare_in_memory_final_task_payload_charge(
                    &task,
                    &notification,
                    work_descriptor.as_ref(),
                    initial_work.is_some(),
                    accepted_input_bytes,
                    history_opt,
                    original_operation.as_ref(),
                )?;
                let admission =
                    state
                        .payload_accounting
                        .admit(&task_id, payload_charge, principal)?;
                state
                    .payload_accounting
                    .commit(task_id.clone(), payload_charge, admission);

                record_task_state_change(&mut state.task_states, None, Some(task.base().status));
                state.tasks.insert(task_id.clone(), task);
                state
                    .latest_notifications
                    .insert(task_id.clone(), notification);
                state.generations.insert(task_id.clone(), generation);
                state
                    .creation_generations
                    .insert(task_id.clone(), record.creation_generation);

                if let Some(principal) = principal {
                    state
                        .authenticated_principals
                        .insert(task_id.clone(), principal);
                }
                if let Some(tool_name) = record.original_operation_tool_name {
                    recovered_tool_names.insert(task_id.clone(), tool_name);
                }
                if let Some(operation) = original_operation {
                    state.original_operations.insert(task_id.clone(), operation);
                }
                if let Some(desc) = work_descriptor {
                    state.work_descriptors.insert(task_id.clone(), desc);
                }
                if let Some(work) = initial_work {
                    state.initial_work.insert(task_id.clone(), work);
                }
                if let Some(inputs) = accepted_inputs {
                    state.accepted_inputs.insert(task_id.clone(), inputs);
                }
                if !key_history.keys.is_empty() {
                    state.input_key_history.insert(task_id.clone(), key_history);
                }
                if cancellation_requested {
                    state.cancellation_requests.insert(task_id.clone());
                }
                if let Some(expires_at) = expires_at {
                    state.set_retention_deadline(task_id.clone(), expires_at);
                }

                let left_total_ms = record
                    .execution_remaining_total_ms
                    .saturating_sub(elapsed_ms);
                let total_deadline = now
                    .checked_add(StdDuration::from_millis(left_total_ms))
                    .ok_or_else(|| {
                        McpError::invalid_request(
                            "Durable task execution deadline is not representable",
                        )
                    })?;
                let budget = FinalTaskExecutionBudget::new(
                    total_deadline,
                    None,
                    record.execution_attempts,
                    limits,
                )?;
                state.execution_budgets.insert(task_id.clone(), budget);
                state.refresh_execution_expiry(&task_id);
            }

            // Rehydrate retention audit / idempotency journal entries.
            let policy = state.retention_journal.policy;
            let policy_lifetime_ms = duration_to_ms_u64(policy.lifetime);
            for entry in persisted.retention_entries {
                if entry.sequence == 0 || entry.sequence > state.retention_journal.next_sequence {
                    return Err(McpError::invalid_request(
                        "Durable retention audit journal has invalid sequence ordering",
                    ));
                }
                if entry.generation == 0 || entry.generation > persisted.next_generation {
                    return Err(McpError::invalid_request(
                        "Durable retention audit journal has invalid task generation",
                    ));
                }
                let mut left_ms = entry.remaining_lifetime_ms.saturating_sub(elapsed_ms);
                if left_ms == 0 {
                    needs_rewrite = true;
                    continue;
                }
                if left_ms > policy_lifetime_ms {
                    left_ms = policy_lifetime_ms;
                    needs_rewrite = true;
                }
                let task_id = FinalTaskId::parse(entry.task_id).map_err(|_| {
                    McpError::invalid_request("Durable retention audit entry has invalid task ID")
                })?;
                if state.generations.get(&task_id) == Some(&entry.generation) {
                    return Err(McpError::invalid_request(
                        "Durable retention audit entry collides with a live retained task",
                    ));
                }
                let receipt = TaskRetentionReceipt::new(
                    entry.sequence,
                    &task_id,
                    entry.generation,
                    entry.reason.into(),
                    entry.released_payload_bytes,
                )?;
                let charged_bytes = task_id
                    .as_str()
                    .len()
                    .checked_mul(2)
                    .and_then(|b| b.checked_add(96))
                    .ok_or_else(|| {
                        McpError::invalid_request("Durable retention audit charge overflow")
                    })?;
                let next_retained = state
                    .retention_journal
                    .retained_bytes
                    .checked_add(charged_bytes)
                    .filter(|bytes| *bytes <= policy.max_bytes)
                    .ok_or_else(|| {
                        McpError::invalid_request(
                            "Durable retention audit byte capacity exceeded on load",
                        )
                    })?;
                if state.retention_journal.entries.len() >= policy.max_records {
                    return Err(McpError::invalid_request(
                        "Durable retention audit record capacity exceeded on load",
                    ));
                }
                let expires_at = now
                    .checked_add(StdDuration::from_millis(left_ms))
                    .ok_or_else(|| {
                        McpError::invalid_request(
                            "Durable retention audit expiry is not representable",
                        )
                    })?;
                let key = (task_id.clone(), entry.generation);
                if state.retention_journal.by_target.contains_key(&key) {
                    return Err(McpError::invalid_request(
                        "Durable retention audit journal contains duplicate task target",
                    ));
                }
                if state
                    .retention_journal
                    .entries
                    .insert(
                        entry.sequence,
                        InMemoryTaskRetentionEntry {
                            task_id,
                            receipt,
                            expires_at,
                            charged_bytes,
                        },
                    )
                    .is_some()
                {
                    return Err(McpError::invalid_request(
                        "Durable retention audit journal contains duplicate sequence",
                    ));
                }
                state
                    .retention_journal
                    .by_target
                    .insert(key, entry.sequence);
                state.retention_journal.retained_bytes = next_retained;
            }

            // Reclaim anything that reached expiry right at open time.
            let count_before = state.tasks.len();
            reclaim_expired_in_memory_final_tasks(&mut state, now, &timestamp);
            if state.tasks.len() != count_before {
                needs_rewrite = true;
            }
            recovered_tool_names.retain(|task_id, _| state.tasks.contains_key(task_id));
        }

        *self
            .persisted_tool_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = recovered_tool_names;

        if needs_rewrite {
            let snapshot = {
                let state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let saved_at_unix_ms = (self.unix_ms_clock)()?;
                let now = self.inner.sample_clock()?;
                let tool_names = self
                    .persisted_tool_names
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                encode_durable_state(&state, &tool_names, now, saved_at_unix_ms)?
            };
            self.write_snapshot_atomically(&snapshot)
                .map_err(SnapshotCommitFailure::into_error)?;
        }

        self.remove_stale_tmp_files(&stale_names)?;
        Ok(())
    }
}

impl FinalTaskStore for FileFinalTaskStore {
    fn operator_handle(&self) -> Option<TaskOperatorHandle> {
        Some(self.inner.operator_handle())
    }

    fn retention_administration_policy(&self) -> McpResult<TaskRetentionPolicy> {
        self.read_healthy(InMemoryFinalTaskStore::retention_administration_policy)
    }

    fn reclaim_terminal_task_if_current(
        &self,
        cx: &Cx,
        task_id: &FinalTaskId,
        generation: u64,
        reason: TaskRetentionReason,
    ) -> McpResult<TaskRetentionReclamation> {
        self.run_durable_mutation(|inner| {
            inner.reclaim_terminal_task_if_current(cx, task_id, generation, reason)
        })
    }

    fn task_retention_audit(
        &self,
        cx: &Cx,
        after: Option<u64>,
        limit: usize,
    ) -> McpResult<TaskRetentionAuditPage> {
        self.read_healthy(|inner| inner.task_retention_audit(cx, after, limit))
    }

    fn execution_limits(&self) -> McpResult<FinalTaskExecutionLimits> {
        self.read_healthy(InMemoryFinalTaskStore::execution_limits)
    }

    fn task_execution_budget_if_current(
        &self,
        expected: &FinalTaskSnapshot,
    ) -> McpResult<Option<FinalTaskExecutionBudget>> {
        self.read_healthy(|inner| inner.task_execution_budget_if_current(expected))
    }

    fn expire_task_execution_if_current(
        &self,
        expected: &FinalTaskSnapshot,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| inner.expire_task_execution_if_current(expected))
    }

    fn next_expired_execution_snapshot(&self) -> McpResult<Option<FinalTaskSnapshot>> {
        self.read_healthy(InMemoryFinalTaskStore::next_expired_execution_snapshot)
    }

    fn create_task(
        &self,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> McpResult<()> {
        self.run_durable_mutation(|inner| inner.create_task(task, notification))
    }

    fn create_task_with_work(
        &self,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
        work_descriptor: FinalTaskWorkDescriptor,
    ) -> McpResult<FinalTaskSnapshot> {
        self.run_durable_mutation(|inner| {
            inner.create_task_with_work(task, notification, work_descriptor)
        })
    }

    fn create_task_with_authenticated_work(
        &self,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
        work_descriptor: FinalTaskWorkDescriptor,
        principal: Sha256Digest,
    ) -> McpResult<FinalTaskSnapshot> {
        self.run_durable_mutation(|inner| {
            inner.create_task_with_authenticated_work(
                task,
                notification,
                work_descriptor,
                principal,
            )
        })
    }

    fn create_task_with_operation(
        &self,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
        work_descriptor: FinalTaskWorkDescriptor,
        principal: Option<Sha256Digest>,
        operation: FinalTaskOperation,
    ) -> McpResult<FinalTaskSnapshot> {
        self.run_durable_mutation(|inner| {
            inner.create_task_with_operation(
                task,
                notification,
                work_descriptor,
                principal,
                operation,
            )
        })
    }

    fn get_task_access_metadata(
        &self,
        task_id: &FinalTaskId,
    ) -> McpResult<Option<FinalTaskAccessMetadata>> {
        self.read_healthy(|inner| inner.get_task_access_metadata(task_id))
    }

    fn get_handoff_access_metadata(
        &self,
        task_id: &FinalTaskId,
        claim_generation: u64,
        owner_id: &str,
        dispatch_fence: u64,
    ) -> McpResult<Option<FinalTaskAccessMetadata>> {
        self.read_healthy(|inner| {
            inner.get_handoff_access_metadata(task_id, claim_generation, owner_id, dispatch_fence)
        })
    }

    fn get_task(&self, task_id: &FinalTaskId) -> McpResult<Option<FinalTask>> {
        self.read_healthy(|inner| inner.get_task(task_id))
    }

    fn get_task_snapshot(&self, task_id: &FinalTaskId) -> McpResult<Option<FinalTaskSnapshot>> {
        self.read_healthy(|inner| inner.get_task_snapshot(task_id))
    }

    fn replace_task(
        &self,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> McpResult<()> {
        self.run_durable_mutation(|inner| inner.replace_task(task, notification))
    }

    fn replace_task_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.replace_task_if_current(expected, task, notification)
        })
    }

    fn replace_task_and_append_input_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
        input_responses: FinalTaskInputResponses,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| {
            inner.replace_task_and_append_input_if_current(
                expected,
                task,
                notification,
                input_responses,
            )
        })
    }

    fn replace_task_and_clear_input_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| {
            inner.replace_task_and_clear_input_if_current(expected, task, notification)
        })
    }

    fn replace_task_and_clear_input_for_handoff_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        owner_id: &str,
        dispatch_fence: u64,
        cancellation_required: bool,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| {
            inner.replace_task_and_clear_input_for_handoff_if_current(
                expected,
                owner_id,
                dispatch_fence,
                cancellation_required,
                task,
                notification,
            )
        })
    }

    fn update_working_status_for_handoff_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        owner_id: &str,
        dispatch_fence: u64,
        task: FinalTask,
        notification: FinalTaskStatusNotification,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| {
            inner.update_working_status_for_handoff_if_current(
                expected,
                owner_id,
                dispatch_fence,
                task,
                notification,
            )
        })
    }

    fn take_input_if_current(
        &self,
        expected: &FinalTaskSnapshot,
    ) -> McpResult<Option<FinalTaskInputResponses>> {
        self.run_durable_mutation(|inner| inner.take_input_if_current(expected))
    }

    fn take_input_for_owner_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        owner_id: &str,
    ) -> McpResult<Option<FinalTaskInputResponses>> {
        self.run_durable_mutation(|inner| inner.take_input_for_owner_if_current(expected, owner_id))
    }

    fn take_input_handoff_for_owner_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        owner_id: &str,
    ) -> McpResult<Option<FinalTaskAcceptedInputClaim>> {
        self.run_durable_mutation(|inner| {
            inner.take_input_handoff_for_owner_if_current(expected, owner_id)
        })
    }

    fn work_descriptor_if_current(
        &self,
        expected: &FinalTaskSnapshot,
    ) -> McpResult<Option<FinalTaskWorkDescriptor>> {
        self.read_healthy(|inner| inner.work_descriptor_if_current(expected))
    }

    fn next_initial_work_snapshot_after(
        &self,
        after_task_id: Option<&FinalTaskId>,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.read_healthy(|inner| inner.next_initial_work_snapshot_after(after_task_id))
    }

    fn next_initial_work_snapshot(&self) -> McpResult<Option<FinalTaskSnapshot>> {
        self.read_healthy(InMemoryFinalTaskStore::next_initial_work_snapshot)
    }

    fn take_initial_work_if_current(
        &self,
        expected: &FinalTaskSnapshot,
    ) -> McpResult<Option<FinalTaskWorkDescriptor>> {
        self.run_durable_mutation(|inner| inner.take_initial_work_if_current(expected))
    }

    fn take_initial_work_for_owner_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        owner_id: &str,
    ) -> McpResult<Option<FinalTaskWorkDescriptor>> {
        self.run_durable_mutation(|inner| {
            inner.take_initial_work_for_owner_if_current(expected, owner_id)
        })
    }

    fn take_initial_work_handoff_for_owner_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        owner_id: &str,
    ) -> McpResult<Option<FinalTaskInitialWorkClaim>> {
        self.run_durable_mutation(|inner| {
            inner.take_initial_work_handoff_for_owner_if_current(expected, owner_id)
        })
    }

    fn restore_initial_work_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        work_descriptor: FinalTaskWorkDescriptor,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.restore_initial_work_if_current(task_id, generation, work_descriptor)
        })
    }

    fn restore_initial_work_for_owner_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        owner_id: &str,
        dispatch_fence: Option<u64>,
        work_descriptor: FinalTaskWorkDescriptor,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.restore_initial_work_for_owner_if_current(
                task_id,
                generation,
                owner_id,
                dispatch_fence,
                work_descriptor,
            )
        })
    }

    fn next_accepted_input_snapshot_after(
        &self,
        after_task_id: Option<&FinalTaskId>,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.read_healthy(|inner| inner.next_accepted_input_snapshot_after(after_task_id))
    }

    fn next_accepted_input_snapshot(&self) -> McpResult<Option<FinalTaskSnapshot>> {
        self.read_healthy(InMemoryFinalTaskStore::next_accepted_input_snapshot)
    }

    fn restore_input_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        input_responses: FinalTaskInputResponses,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.restore_input_if_current(task_id, generation, input_responses)
        })
    }

    fn restore_input_for_owner_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        owner_id: &str,
        dispatch_fence: Option<u64>,
        input_responses: FinalTaskInputResponses,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.restore_input_for_owner_if_current(
                task_id,
                generation,
                owner_id,
                dispatch_fence,
                input_responses,
            )
        })
    }

    fn begin_handoff_dispatch_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.begin_handoff_dispatch_if_current(task_id, generation)
        })
    }

    fn begin_handoff_dispatch_for_owner_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        owner_id: &str,
    ) -> McpResult<Option<u64>> {
        self.run_durable_mutation(|inner| {
            inner.begin_handoff_dispatch_for_owner_if_current(task_id, generation, owner_id)
        })
    }

    fn renew_handoff_dispatch_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        owner_id: &str,
        dispatch_fence: u64,
    ) -> McpResult<bool> {
        self.read_healthy(|inner| {
            inner.renew_handoff_dispatch_if_current(task_id, generation, owner_id, dispatch_fence)
        })
    }

    fn handoff_dispatch_lease_heartbeat_interval(&self) -> McpResult<StdDuration> {
        self.read_healthy(InMemoryFinalTaskStore::handoff_dispatch_lease_heartbeat_interval)
    }

    fn finish_handoff_dispatch_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.finish_handoff_dispatch_if_current(task_id, generation)
        })
    }

    fn finish_handoff_dispatch_for_owner_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
        owner_id: &str,
        dispatch_fence: u64,
    ) -> McpResult<bool> {
        self.run_durable_mutation(|inner| {
            inner.finish_handoff_dispatch_for_owner_if_current(
                task_id,
                generation,
                owner_id,
                dispatch_fence,
            )
        })
    }

    fn request_cancellation(&self, task_id: &FinalTaskId) -> McpResult<()> {
        self.run_durable_mutation(|inner| inner.request_cancellation(task_id))
    }

    fn request_cancellation_if_current(&self, expected: &FinalTaskSnapshot) -> McpResult<bool> {
        self.run_durable_mutation(|inner| inner.request_cancellation_if_current(expected))
    }

    fn request_cancellation_and_clear_input_if_current(
        &self,
        expected: &FinalTaskSnapshot,
        cancelled_task: FinalTask,
        cancelled_notification: FinalTaskStatusNotification,
    ) -> McpResult<Option<FinalTaskSnapshot>> {
        self.run_durable_mutation(|inner| {
            inner.request_cancellation_and_clear_input_if_current(
                expected,
                cancelled_task,
                cancelled_notification,
            )
        })
    }

    fn is_cancellation_requested(&self, task_id: &FinalTaskId) -> McpResult<bool> {
        self.read_healthy(|inner| inner.is_cancellation_requested(task_id))
    }

    fn retention_clock_now(&self) -> Instant {
        self.inner.retention_clock_now()
    }

    fn task_retention_deadline_if_current(
        &self,
        task_id: &FinalTaskId,
        generation: u64,
    ) -> McpResult<Option<FinalTaskRetentionDeadline>> {
        self.read_healthy(|inner| inner.task_retention_deadline_if_current(task_id, generation))
    }
}

fn encode_durable_state(
    state: &InMemoryFinalTaskState,
    persisted_tool_names: &BTreeMap<FinalTaskId, String>,
    now: Instant,
    saved_at_unix_ms: u64,
) -> McpResult<DurableStoreStateV1> {
    let mut tasks = Vec::with_capacity(state.tasks.len());
    for (task_id, task) in &state.tasks {
        let latest_notification = state
            .latest_notifications
            .get(task_id)
            .cloned()
            .ok_or_else(|| {
                McpError::internal_error("Durable task store record is missing notification")
            })?;
        let generation = *state.generations.get(task_id).ok_or_else(|| {
            McpError::internal_error("Durable task store record is missing generation")
        })?;
        let creation_generation = *state.creation_generations.get(task_id).ok_or_else(|| {
            McpError::internal_error("Durable task store record is missing creation generation")
        })?;
        let authenticated_principal_hex = state
            .authenticated_principals
            .get(task_id)
            .map(|digest| encode_hex_lower(digest.as_bytes()));
        let original_operation_tool_name = state
            .original_operations
            .get(task_id)
            .map(|op| op.tool_name().to_owned())
            .or_else(|| persisted_tool_names.get(task_id).cloned());
        let work_descriptor = state
            .work_descriptors
            .get(task_id)
            .map(|d| d.as_value().clone());
        let initial_work = state
            .initial_work
            .get(task_id)
            .map(|d| d.as_value().clone());
        let accepted_inputs = state.accepted_inputs.get(task_id).cloned();
        let input_key_history = state
            .input_key_history
            .get(task_id)
            .map(|history| history.keys.iter().cloned().collect())
            .unwrap_or_default();
        let cancellation_requested = state.cancellation_requests.contains(task_id);
        let had_active_lease = state.handoff_leases.contains_key(task_id);
        let remaining_retention_ms = state
            .expires_at
            .get(task_id)
            .map(|deadline| duration_to_ms_u64(deadline.saturating_duration_since(now)));

        let budget = state.execution_budgets.get(task_id).ok_or_else(|| {
            McpError::internal_error("Durable task store record is missing its execution budget")
        })?;
        let limits = budget.limits();

        tasks.push(DurableTaskRecordV1 {
            task_id: task_id.as_str().to_owned(),
            task: task.clone(),
            latest_notification,
            generation,
            creation_generation,
            authenticated_principal_hex,
            original_operation_tool_name,
            work_descriptor,
            initial_work,
            accepted_inputs,
            input_key_history,
            cancellation_requested,
            had_active_lease,
            remaining_retention_ms,
            execution_remaining_total_ms: duration_to_ms_u64(
                budget.total_deadline().saturating_duration_since(now),
            ),
            execution_attempts: budget.attempts(),
            execution_total_limit_ms: duration_to_ms_u64(limits.total_runtime()),
            execution_attempt_limit_ms: duration_to_ms_u64(limits.attempt_runtime()),
            execution_max_attempts: limits.max_attempts(),
        });
    }

    let mut retention_entries = Vec::with_capacity(state.retention_journal.entries.len());
    for entry in state.retention_journal.entries.values() {
        let remaining_ms = duration_to_ms_u64(entry.expires_at.saturating_duration_since(now));
        if remaining_ms == 0 {
            continue;
        }
        retention_entries.push(DurableRetentionEntryV1 {
            sequence: entry.receipt.sequence(),
            task_id: entry.task_id.as_str().to_owned(),
            generation: entry.receipt.generation(),
            reason: entry.receipt.reason().into(),
            released_payload_bytes: entry.receipt.released_payload_bytes(),
            remaining_lifetime_ms: remaining_ms,
        });
    }

    Ok(DurableStoreStateV1 {
        saved_at_unix_ms,
        next_generation: state.next_generation,
        next_dispatch_fence: state.next_dispatch_fence,
        retention_next_sequence: state.retention_journal.next_sequence,
        tasks,
        retention_entries,
    })
}

fn ensure_non_symlink_directory(path: &Path) -> McpResult<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(McpError::invalid_request(
                    "Durable task store path must not be a symbolic link",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(McpError::invalid_request(
                    "Durable task store path must be a directory",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(path).map_err(|_| {
                McpError::invalid_request("Could not create durable task store directory")
            })?;
            let meta = std::fs::symlink_metadata(path).map_err(|_| {
                McpError::invalid_request("Could not inspect created durable task store directory")
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(McpError::invalid_request(
                    "Durable task store path is not a real directory",
                ));
            }
            Ok(())
        }
        Err(_) => Err(McpError::invalid_request(
            "Could not inspect durable task store directory",
        )),
    }
}

fn acquire_exclusive_lock(dir: &Dir) -> McpResult<StdFile> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .follow(FollowSymlinks::No)
        .nonblock(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let cap_file = dir
        .open_with(LOCK_FILE_NAME, &opts)
        .map_err(|_| McpError::invalid_request("Could not open durable task store lock file"))?;
    let std_file = cap_file.into_std();
    let lock_meta = std_file
        .metadata()
        .map_err(|_| McpError::internal_error("Could not inspect durable task store lock file"))?;
    if !lock_meta.is_file() {
        return Err(McpError::invalid_request(
            "Durable task store lock path must be a regular file",
        ));
    }
    match std_file.try_lock() {
        Ok(()) => Ok(std_file),
        Err(std::fs::TryLockError::WouldBlock) => Err(McpError::invalid_request(
            "Durable task store directory is already locked by another active owner",
        )),
        Err(std::fs::TryLockError::Error(_)) => Err(McpError::internal_error(
            "Could not acquire exclusive lock on durable task store",
        )),
    }
}

#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
fn ensure_supported_durability_platform() -> McpResult<()> {
    #[cfg(unix)]
    {
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Err(McpError::invalid_request(
            "FileFinalTaskStore requires Unix directory fsync and exclusive descriptor semantics; non-Unix targets are unsupported",
        ))
    }
}

fn sync_directory(dir: &Dir) -> McpResult<()> {
    #[cfg(unix)]
    {
        let dir_handle = dir.open(".").map_err(|_| {
            McpError::internal_error("Could not open durable task store directory for fsync")
        })?;
        dir_handle.sync_all().map_err(|_| {
            McpError::internal_error("Could not fsync durable task store directory")
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(McpError::invalid_request(
            "Durable task store directory fsync is unsupported on non-Unix targets",
        ))
    }
}

fn system_unix_ms() -> McpResult<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| McpError::internal_error("System wall clock precedes Unix epoch"))?;
    Ok(duration_to_ms_u64(duration))
}

fn duration_to_ms_u64(duration: StdDuration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_sha256(hex: &str) -> Option<Sha256Digest> {
    if hex.len() != SHA256_DIGEST_BYTES * 2 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; SHA256_DIGEST_BYTES];
    for i in 0..SHA256_DIGEST_BYTES {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(Sha256Digest::from_bytes(out))
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use fastmcp_protocol::{TaskBase as FinalTaskBase, TaskDuration as FinalTaskDuration};
    use serde_json::json;

    use super::*;
    use crate::tasks::{
        FinalTaskRuntime, FinalTaskRuntimeConfig, TaskAccessAction, TaskAccessAuthorizer,
        TaskExecutionAuthorizer,
    };

    fn make_working_task(
        id: &str,
        ttl_ms: Option<u64>,
    ) -> (FinalTask, FinalTaskStatusNotification) {
        let ts = FinalTaskTimestamp::parse("2090-07-28T12:00:00.000Z").unwrap();
        let base = FinalTaskBase {
            task_id: FinalTaskId::parse(id).unwrap(),
            status: FinalTaskStatus::Working,
            status_message: Some("queued".to_owned()),
            created_at: ts.clone(),
            last_updated_at: ts,
            ttl_ms: ttl_ms.map(|ms| FinalTaskDuration::from_json_integer(ms.into()).unwrap()),
            poll_interval_ms: Some(FinalTaskDuration::from_json_integer(50_u64.into()).unwrap()),
        };
        let task = FinalTask::Working(base);
        let notification = final_task_notification(&task);
        (task, notification)
    }

    fn temp_store_dir(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "fastmcp-file-task-store-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    struct AllowRegisteredTask;

    impl TaskAccessAuthorizer for AllowRegisteredTask {
        fn authorize(
            &self,
            _ctx: &fastmcp_core::McpContext,
            _action: TaskAccessAction,
            operation: &FinalTaskOperation,
        ) -> McpResult<()> {
            assert!(operation.is_registered());
            Ok(())
        }
    }

    impl TaskExecutionAuthorizer for AllowRegisteredTask {
        fn authorize(&self, task: &FinalTaskAccessMetadata) -> McpResult<()> {
            assert!(task.original_operation().unwrap().is_registered());
            Ok(())
        }
    }

    struct InventoryTaskTool;

    impl crate::ToolHandler for InventoryTaskTool {
        fn definition(&self) -> fastmcp_protocol::Tool {
            fastmcp_protocol::Tool {
                name: "long_report".to_owned(),
                description: None,
                input_schema: json!({"type":"object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: Vec::new(),
                annotations: None,
            }
        }

        fn call(
            &self,
            _ctx: &fastmcp_core::McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<fastmcp_protocol::Content>> {
            panic!("inventory and explicit reauthorization must never execute the tool")
        }

        fn declares_final_tasks(&self) -> bool {
            true
        }
    }

    fn inventory_server() -> crate::Server {
        crate::ServerBuilder::new("task-recovery-review", "1.0.0")
            .tool(InventoryTaskTool)
            .build()
    }

    #[test]
    fn reauthorization_inventory_recovers_nonrunnable_records_through_public_server() {
        let dir = temp_store_dir("inventory-nonrunnable");
        let config = FileFinalTaskStoreConfig {
            execution_limits: FinalTaskExecutionLimits::new(
                StdDuration::from_secs(3600),
                StdDuration::from_secs(60),
                1,
            )
            .unwrap(),
            ..FileFinalTaskStoreConfig::default()
        };
        let ctx = fastmcp_core::McpContext::new(Cx::for_testing(), 1).with_auth(
            fastmcp_core::AuthContext::with_subject("reviewed-owner")
                .with_session_owner(Sha256Digest::from_bytes([49; 32])),
        );
        let principal = super::super::task_request_principal(&ctx).unwrap();
        let mut creation_generations = BTreeMap::new();
        {
            let store = FileFinalTaskStore::open_with_config(&dir, config.clone()).unwrap();
            let registration = Arc::new(());
            for (id, status) in [
                ("inventory-a-waiting", FinalTaskStatus::InputRequired),
                ("inventory-b-completed", FinalTaskStatus::Completed),
                ("inventory-c-failed", FinalTaskStatus::Failed),
                ("inventory-d-cancelled", FinalTaskStatus::Cancelled),
                ("inventory-e-exhausted", FinalTaskStatus::Working),
            ] {
                let (task, notification) = make_working_task(id, Some(60_000));
                let created = store
                    .create_task_with_operation(
                        task,
                        notification,
                        FinalTaskWorkDescriptor::new(json!({"job":id})).unwrap(),
                        principal,
                        FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                    )
                    .unwrap();
                creation_generations.insert(id.to_owned(), created.creation_generation());
                let mut base = created.task().base().clone();
                base.status = status;
                let replacement = match status {
                    FinalTaskStatus::InputRequired => FinalTask::InputRequired {
                        base,
                        input_requests: serde_json::from_value(json!({
                            "confirm":{"method":"roots/list"}
                        }))
                        .unwrap(),
                    },
                    FinalTaskStatus::Completed => FinalTask::Completed {
                        base,
                        result: serde_json::from_value(json!({
                            "content":[{"type":"text","text":"retained report"}]
                        }))
                        .unwrap(),
                    },
                    FinalTaskStatus::Failed => FinalTask::Failed {
                        base,
                        error: serde_json::from_value(json!({
                            "code":-32000,"message":"retained failure"
                        }))
                        .unwrap(),
                    },
                    FinalTaskStatus::Cancelled => FinalTask::Cancelled(base),
                    FinalTaskStatus::Working => {
                        let _claim = store
                            .take_initial_work_handoff_for_owner_if_current(&created, "old-worker")
                            .unwrap()
                            .unwrap();
                        continue;
                    }
                };
                store
                    .replace_task(replacement.clone(), final_task_notification(&replacement))
                    .unwrap();
            }
        }

        let store = Arc::new(FileFinalTaskStore::open_with_config(&dir, config).unwrap());
        assert!(store.next_initial_work_snapshot().unwrap().is_none());
        assert!(store.next_accepted_input_snapshot().unwrap().is_none());
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let before_charge = store.retained_payload_bytes();
        let page = store.reauthorization_page(None, 8).unwrap();
        assert_eq!(page.snapshots().len(), 5);
        assert_eq!(page.inspected_records(), 5);
        assert!(page.next_after().is_none());
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            before_disk
        );
        assert_eq!(store.retained_payload_bytes(), before_charge);
        let debug = format!("{page:?}");
        assert!(debug.contains("snapshot_count: 5"));
        for sensitive in [
            "inventory-a-waiting",
            "retained report",
            "reviewed-owner",
            "long_report",
        ] {
            assert!(!debug.contains(sensitive));
        }

        let runtime = FinalTaskRuntime::new(
            store.clone(),
            FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
            Arc::new(|_| {}),
        );
        let server = inventory_server();
        for reviewed in page.snapshots() {
            let id = &reviewed.task().base().task_id;
            assert_eq!(reviewed.authenticated_principal(), principal);
            assert_eq!(
                reviewed.creation_generation(),
                creation_generations[id.as_str()]
            );
            assert!(!reviewed.original_operation().unwrap().is_registered());
            assert!(
                runtime
                    .task_for_request(&ctx, id, TaskAccessAction::Get)
                    .is_err()
            );
            let budget = store
                .task_execution_budget_if_current(reviewed)
                .unwrap()
                .unwrap();
            let admitted = server
                .reauthorize_file_task(&store, reviewed)
                .unwrap()
                .unwrap();
            assert!(admitted.generation() > reviewed.generation());
            assert_eq!(
                admitted.creation_generation(),
                reviewed.creation_generation()
            );
            assert_eq!(admitted.authenticated_principal(), principal);
            assert!(
                super::super::final_tasks_match_exactly(admitted.task(), reviewed.task()).unwrap()
            );
            assert!(admitted.original_operation().unwrap().is_registered());
            let retained_budget = store
                .task_execution_budget_if_current(&admitted)
                .unwrap()
                .unwrap();
            assert_eq!(retained_budget.total_deadline(), budget.total_deadline());
            assert_eq!(retained_budget.attempts(), budget.attempts());
            if matches!(admitted.task(), FinalTask::Working(_)) {
                assert_eq!(retained_budget.attempts(), 1);
            }
            assert!(
                runtime
                    .task_for_request(&ctx, id, TaskAccessAction::Get)
                    .is_err()
            );
        }
        assert_eq!(store.retained_payload_bytes(), before_charge);
        runtime
            .install_access_authorizer(Arc::new(AllowRegisteredTask))
            .unwrap();
        for reviewed in page.snapshots() {
            let loaded = runtime
                .task_for_request(&ctx, &reviewed.task().base().task_id, TaskAccessAction::Get)
                .unwrap();
            if matches!(reviewed.task(), FinalTask::Working(_)) {
                assert!(
                    matches!(loaded.task(), FinalTask::Failed { .. }),
                    "exhausted Working task must fail on first authorized access"
                );
            } else {
                assert!(
                    super::super::final_tasks_match_exactly(loaded.task(), reviewed.task())
                        .unwrap()
                );
            }
        }
        let admitted_page = store.reauthorization_page(None, 8).unwrap();
        assert!(admitted_page.snapshots().is_empty());
        assert!(admitted_page.next_after().is_none());
        assert!(store.next_initial_work_snapshot().unwrap().is_none());
    }

    #[test]
    fn reauthorization_inventory_paginates_live_and_blocked_records_with_strict_limits() {
        let dir = temp_store_dir("inventory-pagination");
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let registration = Arc::new(());
            for id in ["inventory-a", "inventory-b", "inventory-c"] {
                let (task, notification) = make_working_task(id, Some(60_000));
                store
                    .create_task_with_operation(
                        task,
                        notification,
                        FinalTaskWorkDescriptor::new(json!({"job":id})).unwrap(),
                        None,
                        FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                    )
                    .unwrap();
            }
            let (task, notification) = make_working_task("inventory-0-no-operation", Some(60_000));
            store.create_task(task, notification).unwrap();
        }
        let store = FileFinalTaskStore::open(&dir).unwrap();
        let server = inventory_server();
        let all = store
            .reauthorization_page(None, FileFinalTaskStore::MAX_REAUTHORIZATION_PAGE_SIZE)
            .unwrap();
        assert_eq!(all.snapshots().len(), 3);
        assert_eq!(all.inspected_records(), 3);
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let charge = store.retained_payload_bytes();
        for limit in [
            0,
            FileFinalTaskStore::MAX_REAUTHORIZATION_PAGE_SIZE + 1,
            usize::MAX,
        ] {
            let error = store.reauthorization_page(None, limit).unwrap_err();
            assert!(error.message.contains("out of bounds"));
            assert_reauthorization_preserves_state(
                &store,
                &all.snapshots()[0],
                &dir,
                &before_disk,
                charge,
            );
        }
        server
            .reauthorize_file_task(&store, &all.snapshots()[0])
            .unwrap()
            .unwrap();
        let first = store.reauthorization_page(None, 1).unwrap();
        assert!(first.snapshots().is_empty());
        assert_eq!(first.inspected_records(), 1);
        assert_eq!(first.next_after().unwrap().as_str(), "inventory-a");
        let second = store.reauthorization_page(first.next_after(), 1).unwrap();
        assert_eq!(
            second.snapshots()[0].task().base().task_id.as_str(),
            "inventory-b"
        );
        let blocked = &second.snapshots()[0];
        let _claim = store
            .take_initial_work_handoff_for_owner_if_current(blocked, "current-worker")
            .unwrap()
            .unwrap();
        let blocked_page = store.reauthorization_page(first.next_after(), 1).unwrap();
        assert_eq!(blocked_page.snapshots().len(), 1);
        assert_eq!(
            blocked_page.snapshots()[0].generation(),
            blocked.generation()
        );
        assert!(
            server
                .reauthorize_file_task(&store, &blocked_page.snapshots()[0])
                .unwrap()
                .is_none()
        );
        let last = store.reauthorization_page(second.next_after(), 1).unwrap();
        assert_eq!(
            last.snapshots()[0].task().base().task_id.as_str(),
            "inventory-c"
        );
        assert!(last.next_after().is_none());
    }

    #[test]
    fn reauthorization_inventory_stale_review_cannot_authorize_a_replacement() {
        let (dir, store, _, _) = recovered_operation_fixture("inventory-stale", None, None);
        let page = store.reauthorization_page(None, 1).unwrap();
        let reviewed = &page.snapshots()[0];
        let mut replacement = reviewed.task().clone();
        let FinalTask::Working(base) = &mut replacement else {
            panic!("working inventory fixture expected")
        };
        base.status_message = Some("changed after review".to_owned());
        assert!(
            store
                .replace_task_if_current(
                    reviewed,
                    replacement.clone(),
                    final_task_notification(&replacement),
                )
                .unwrap()
        );
        let fresh = store.reauthorization_page(None, 1).unwrap();
        let current = &fresh.snapshots()[0];
        assert!(current.generation() > reviewed.generation());
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let charge = store.retained_payload_bytes();
        let server = inventory_server();
        assert!(
            server
                .reauthorize_file_task(&store, reviewed)
                .unwrap()
                .is_none()
        );
        assert_reauthorization_preserves_state(&store, current, &dir, &before_disk, charge);
        assert!(
            server
                .reauthorize_file_task(&store, current)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .reauthorization_page(None, 1)
                .unwrap()
                .snapshots()
                .is_empty()
        );
    }

    #[test]
    fn reauthorization_inventory_filters_expiry_without_mutation_or_cursor_loss() {
        for waiting_for_input in [true, false] {
            let dir = temp_store_dir("inventory-expiry");
            let elapsed = Arc::new(AtomicU64::new(0));
            let origin = Instant::now();
            let open_store = || {
                let monotonic_elapsed = Arc::clone(&elapsed);
                let persisted_elapsed = Arc::clone(&elapsed);
                FileFinalTaskStore::open_with_clocks(
                    &dir,
                    FileFinalTaskStoreConfig::default(),
                    Arc::new(move || {
                        origin
                            + StdDuration::from_millis(
                                monotonic_elapsed.load(AtomicOrdering::SeqCst),
                            )
                    }),
                    Arc::new(|| Ok(FinalTaskTimestamp::parse("2090-07-28T12:00:00.000Z").unwrap())),
                    Arc::new(
                        move || Ok(1_000_000 + persisted_elapsed.load(AtomicOrdering::SeqCst)),
                    ),
                )
                .unwrap()
            };
            {
                let store = open_store();
                let registration = Arc::new(());
                for (id, ttl) in [("inventory-a-expiring", 100), ("inventory-b-retained", 200)] {
                    let (task, notification) = make_working_task(id, Some(ttl));
                    let created = store
                        .create_task_with_operation(
                            task,
                            notification,
                            FinalTaskWorkDescriptor::new(json!({"job":id})).unwrap(),
                            None,
                            FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                        )
                        .unwrap();
                    let mut base = created.task().base().clone();
                    let replacement = if waiting_for_input {
                        base.status = FinalTaskStatus::InputRequired;
                        FinalTask::InputRequired {
                            base,
                            input_requests: serde_json::from_value(json!({
                                "confirm":{"method":"roots/list"}
                            }))
                            .unwrap(),
                        }
                    } else {
                        base.status = FinalTaskStatus::Completed;
                        FinalTask::Completed {
                            base,
                            result: serde_json::from_value(json!({"content":[]})).unwrap(),
                        }
                    };
                    store
                        .replace_task(replacement.clone(), final_task_notification(&replacement))
                        .unwrap();
                }
            }
            let store = open_store();
            elapsed.store(99, AtomicOrdering::SeqCst);
            let before = store.reauthorization_page(None, 2).unwrap();
            assert_eq!(before.snapshots().len(), 2);
            let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let charge = store.retained_payload_bytes();
            elapsed.store(100, AtomicOrdering::SeqCst);
            let expired_page = store.reauthorization_page(None, 1).unwrap();
            assert!(expired_page.snapshots().is_empty());
            assert_eq!(expired_page.inspected_records(), 1);
            assert_eq!(
                expired_page.next_after().unwrap().as_str(),
                "inventory-a-expiring"
            );
            let retained_page = store
                .reauthorization_page(expired_page.next_after(), 1)
                .unwrap();
            assert_eq!(retained_page.snapshots().len(), 1);
            assert_eq!(
                retained_page.snapshots()[0].task().base().task_id.as_str(),
                "inventory-b-retained"
            );
            assert!(retained_page.next_after().is_none());
            let server = inventory_server();
            assert!(
                server
                    .reauthorize_file_task(&store, &before.snapshots()[0])
                    .unwrap()
                    .is_none()
            );
            for expected in before.snapshots() {
                assert_reauthorization_preserves_state(
                    &store,
                    expected,
                    &dir,
                    &before_disk,
                    charge,
                );
            }
            assert_eq!(
                store.task_count(),
                2,
                "inventory must not reclaim expired state"
            );
            assert!(
                server
                    .reauthorize_file_task(&store, &retained_page.snapshots()[0])
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn reauthorization_inventory_byte_bound_preserves_the_next_eligible_record() {
        let dir = temp_store_dir("inventory-byte-bound");
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let registration = Arc::new(());
            for (idx, id) in [
                "inventory-large-a",
                "inventory-large-b",
                "inventory-large-c",
            ]
            .into_iter()
            .enumerate()
            {
                let (task, notification) = make_working_task(id, Some(60_000));
                let owner = Some(Sha256Digest::from_bytes(
                    [u8::try_from(idx + 1).unwrap(); 32],
                ));
                let created = store
                    .create_task_with_operation(
                        task,
                        notification,
                        FinalTaskWorkDescriptor::new(json!({"job":id})).unwrap(),
                        owner,
                        FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                    )
                    .unwrap();
                let mut base = created.task().base().clone();
                base.status = FinalTaskStatus::Completed;
                let completed = FinalTask::Completed {
                    base,
                    result: serde_json::from_value(json!({
                        "content":[{"type":"text","text":"x".repeat(6 * 1024 * 1024)}]
                    }))
                    .unwrap(),
                };
                store
                    .replace_task(completed.clone(), final_task_notification(&completed))
                    .unwrap();
            }
        }
        let store = FileFinalTaskStore::open(&dir).unwrap();
        let first = store.reauthorization_page(None, 3).unwrap();
        assert_eq!(first.snapshots().len(), 2);
        assert_eq!(first.inspected_records(), 3);
        assert!(
            first.retained_payload_bytes()
                <= FileFinalTaskStore::MAX_REAUTHORIZATION_PAGE_PAYLOAD_BYTES
        );
        assert_eq!(first.next_after().unwrap().as_str(), "inventory-large-b");
        let last = store.reauthorization_page(first.next_after(), 3).unwrap();
        assert_eq!(last.snapshots().len(), 1);
        assert_eq!(
            last.snapshots()[0].task().base().task_id.as_str(),
            "inventory-large-c"
        );
        assert!(last.next_after().is_none());
        // A future incompatible per-record accounting limit fails visibly;
        // the inventory must never silently skip an undiscoverable record.
        let id = last.snapshots()[0].task().base().task_id.clone();
        let mut state = store.inner.state.lock().unwrap();
        state.payload_accounting.records.get_mut(&id).unwrap().total =
            FileFinalTaskStore::MAX_REAUTHORIZATION_PAGE_PAYLOAD_BYTES + 1;
        drop(state);
        assert!(
            store
                .reauthorization_page(first.next_after(), 3)
                .unwrap_err()
                .message
                .contains("payload ceiling")
        );
    }

    #[test]
    fn reauthorization_inventory_rejects_quarantine_and_inherited_process_state() {
        let (dir, mut store, _, _) =
            recovered_operation_fixture("inventory-quarantine", None, None);
        let first = store.reauthorization_page(None, 1).unwrap();
        assert_eq!(first.snapshots().len(), 1);
        let reviewed = &first.snapshots()[0];
        let mut replacement = reviewed.task().clone();
        let FinalTask::Working(base) = &mut replacement else {
            panic!("working inventory fixture expected")
        };
        base.status_message = Some("commit outcome uncertain".to_owned());
        *store.persist_fault.lock().unwrap() = Some(SnapshotCommitFault::AfterRename);
        assert!(
            store
                .replace_task_if_current(
                    reviewed,
                    replacement.clone(),
                    final_task_notification(&replacement),
                )
                .is_err()
        );
        let after_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        assert!(
            store
                .reauthorization_page(None, 1)
                .unwrap_err()
                .message
                .contains("uncertain")
        );
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            after_disk
        );
        drop(store);
        store = FileFinalTaskStore::open(&dir).unwrap();
        let recovered = store.reauthorization_page(None, 1).unwrap();
        assert_eq!(recovered.snapshots().len(), 1);
        assert_eq!(
            recovered.snapshots()[0]
                .task()
                .base()
                .status_message
                .as_deref(),
            Some("commit outcome uncertain")
        );
        let original_process = store.inner.process;
        let generation = original_process.generation;
        store.inner.process.generation = super::super::ProcessGeneration::observed(
            generation.pid() ^ 1,
            *generation.nonce(),
            generation.generation(),
        );
        // Hold both locks while a bounded waiter probes the inherited store.
        // Always release the locks before joining, even on a planted failure.
        let store = Arc::new(store);
        let worker_store = Arc::clone(&store);
        let (sender, receiver) = std::sync::mpsc::channel();
        let transaction = store.tx_lock.lock().unwrap();
        let state = store.inner.state.lock().unwrap();
        let worker = std::thread::spawn(move || {
            sender
                .send(worker_store.reauthorization_page(None, 1))
                .unwrap();
        });
        let refused = receiver.recv_timeout(StdDuration::from_secs(1));
        drop(state);
        drop(transaction);
        worker.join().unwrap();
        assert_eq!(
            refused
                .expect("process rejection must not wait on inherited locks")
                .unwrap_err()
                .message,
            super::super::TASK_PROCESS_UNAVAILABLE,
        );
        let mut store = Arc::try_unwrap(store)
            .ok()
            .expect("worker released the store");
        store.inner.process = original_process;
        assert!(
            inventory_server()
                .reauthorize_file_task(&store, &recovered.snapshots()[0])
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn durable_mutation_error_rolls_back_and_preserves_later_commits() {
        let dir = temp_store_dir("mutation-error-rollback");
        let store = FileFinalTaskStore::open(&dir).unwrap();
        let (retained, retained_notification) = make_working_task("retained", None);
        let retained_id = retained.base().task_id.clone();
        store.create_task(retained, retained_notification).unwrap();
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let before_generation = store.inner.state.lock().unwrap().next_generation;
        let before_writes = store.write_seq.load(AtomicOrdering::Relaxed);
        let (staged, staged_notification) = make_working_task("staged", None);
        let staged_id = staged.base().task_id.clone();

        let error = store
            .run_durable_mutation::<()>(|inner| {
                inner.create_task(staged.clone(), staged_notification.clone())?;
                Err(McpError::internal_error("mutation callback refused"))
            })
            .unwrap_err();
        assert_eq!(error.message, "mutation callback refused");
        assert!(store.get_task(&retained_id).unwrap().is_some());
        assert!(store.get_task(&staged_id).unwrap().is_none());
        assert_eq!(store.task_count(), 1);
        assert_eq!(
            store.inner.state.lock().unwrap().next_generation,
            before_generation
        );
        assert_eq!(store.write_seq.load(AtomicOrdering::Relaxed), before_writes);
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            before_disk
        );
        assert!(!*store.tx_lock.lock().unwrap());

        // A refusal in the current process rolls back normally; it must not
        // quarantine the store or leave a phantom generation behind.
        store.create_task(staged, staged_notification).unwrap();
        drop(store);
        let reopened = FileFinalTaskStore::open(&dir).unwrap();
        assert!(reopened.get_task(&retained_id).unwrap().is_some());
        assert!(reopened.get_task(&staged_id).unwrap().is_some());
        assert_eq!(reopened.task_count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn durable_rollback_rejects_inherited_process_before_state_lock() {
        let dir = temp_store_dir("rollback-process-custody");
        let mut store = FileFinalTaskStore::open(&dir).unwrap();
        let (retained, retained_notification) = make_working_task("retained", None);
        let retained_id = retained.base().task_id.clone();
        store.create_task(retained, retained_notification).unwrap();
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let backup = store.inner.state.lock().unwrap().clone();
        let valid_process_backup = backup.clone();
        let (staged, staged_notification) = make_working_task("staged", None);
        let staged_id = staged.base().task_id.clone();
        store
            .inner
            .create_task(staged, staged_notification)
            .unwrap();

        let original_process = store.inner.process;
        let generation = original_process.generation;
        store.inner.process.generation = super::super::ProcessGeneration::observed(
            generation.pid() ^ 1,
            *generation.nonce(),
            generation.generation(),
        );
        let store = Arc::new(store);
        let worker_store = Arc::clone(&store);
        let (sender, receiver) = std::sync::mpsc::channel();
        let transaction = store.tx_lock.lock().unwrap();
        let state = store.inner.state.lock().unwrap();
        let worker = std::thread::spawn(move || {
            sender
                .send(worker_store.restore_uncommitted_state(backup))
                .unwrap();
        });
        let refused = receiver.recv_timeout(StdDuration::from_secs(2));
        // Release both locks before joining even if the guard is removed, so
        // the negative case fails within its bound instead of hanging a suite.
        drop(state);
        drop(transaction);
        worker.join().unwrap();
        assert_eq!(
            refused
                .expect("rollback process rejection must not wait on inherited locks")
                .unwrap_err()
                .message,
            super::super::TASK_PROCESS_UNAVAILABLE,
        );
        let mut store = Arc::try_unwrap(store)
            .ok()
            .expect("rollback worker released the store");
        store.inner.process = original_process;
        assert!(store.get_task(&staged_id).unwrap().is_some());
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            before_disk
        );

        // The same backup remains usable when only the recorded process
        // identity is restored. The denied attempt never rewrote retained state.
        let transaction = store.healthy_transaction().unwrap();
        store
            .restore_uncommitted_state(valid_process_backup)
            .unwrap();
        drop(transaction);
        assert!(store.get_task(&retained_id).unwrap().is_some());
        assert!(store.get_task(&staged_id).unwrap().is_none());
        assert_eq!(store.task_count(), 1);
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            before_disk
        );
    }

    #[test]
    fn recovered_tool_tasks_require_explicit_reauthorization_and_current_policies() {
        for protected in [false, true] {
            let dir = temp_store_dir("operation-reauthorization");
            let mut ctx = fastmcp_core::McpContext::with_state(
                Cx::for_testing(),
                1,
                fastmcp_core::SessionState::new(),
            );
            if protected {
                ctx = ctx.with_auth(
                    fastmcp_core::AuthContext::with_subject("alice")
                        .with_session_owner(Sha256Digest::from_bytes([17; 32])),
                );
            }
            let principal = super::super::task_request_principal(&ctx).unwrap();
            let id = FinalTaskId::parse("reauthorize-1").unwrap();
            let descriptor = FinalTaskWorkDescriptor::new(json!({"job":"retained"})).unwrap();
            let first_generation;
            {
                let registration = Arc::new(());
                let store = FileFinalTaskStore::open(&dir).unwrap();
                let (task, notification) = make_working_task(id.as_str(), Some(60_000));
                first_generation = store
                    .create_task_with_operation(
                        task,
                        notification,
                        descriptor.clone(),
                        principal,
                        FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                    )
                    .unwrap()
                    .generation();
            }
            let store = Arc::new(FileFinalTaskStore::open(&dir).unwrap());
            let runtime = FinalTaskRuntime::new(
                store.clone(),
                FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
                Arc::new(|_| {}),
            );
            let recovered = store.get_task_snapshot(&id).unwrap().unwrap();
            let original = recovered.original_operation().unwrap();
            assert_eq!(original.tool_name(), "long_report");
            assert!(!original.is_registered());
            for action in [
                TaskAccessAction::Get,
                TaskAccessAction::Update,
                TaskAccessAction::Cancel,
                TaskAccessAction::Listen,
            ] {
                assert!(runtime.task_for_request(&ctx, &id, action).is_err());
            }
            assert!(
                runtime
                    .authorize_task_execution(
                        &store.get_task_access_metadata(&id).unwrap().unwrap()
                    )
                    .is_err()
            );
            let budget = store
                .task_execution_budget_if_current(&recovered)
                .unwrap()
                .unwrap();
            let charge = store.retained_payload_bytes();
            let registration = Arc::new(());
            let operation = FinalTaskOperation::for_tool("long_report", &registration).unwrap();

            // A refused durable commit does not leak the newly reviewed grant.
            store.set_fail_next_persist(true);
            assert!(
                store
                    .reauthorize_recovered_operation(&recovered, operation.clone())
                    .is_err()
            );
            assert_eq!(
                store.get_task_snapshot(&id).unwrap().unwrap().generation(),
                first_generation
            );
            assert!(
                !store
                    .get_task_access_metadata(&id)
                    .unwrap()
                    .unwrap()
                    .original_operation()
                    .unwrap()
                    .is_registered()
            );
            let admitted = store
                .reauthorize_recovered_operation(&recovered, operation.clone())
                .unwrap()
                .unwrap();
            assert!(admitted.generation() > first_generation);
            assert_eq!(
                admitted.creation_generation(),
                recovered.creation_generation()
            );
            assert_eq!(admitted.authenticated_principal(), principal);
            assert_eq!(store.retained_payload_bytes(), charge);
            let retained_budget = store
                .task_execution_budget_if_current(&admitted)
                .unwrap()
                .unwrap();
            assert_eq!(retained_budget.total_deadline(), budget.total_deadline());
            assert_eq!(retained_budget.attempts(), budget.attempts());
            assert_eq!(
                store
                    .work_descriptor_if_current(&admitted)
                    .unwrap()
                    .unwrap()
                    .as_value(),
                descriptor.as_value()
            );
            assert!(
                store
                    .reauthorize_recovered_operation(&recovered, operation)
                    .unwrap()
                    .is_none()
            );

            if protected {
                assert!(
                    runtime
                        .task_for_request(&ctx, &id, TaskAccessAction::Get)
                        .is_err()
                );
                assert!(
                    runtime
                        .authorize_task_execution(
                            &store.get_task_access_metadata(&id).unwrap().unwrap()
                        )
                        .is_err()
                );
                runtime
                    .install_access_authorizer(Arc::new(AllowRegisteredTask))
                    .unwrap();
                runtime
                    .install_execution_authorizer(Arc::new(AllowRegisteredTask))
                    .unwrap();
            }
            runtime
                .task_for_request(&ctx, &id, TaskAccessAction::Get)
                .unwrap();
            runtime
                .authorize_task_execution(&store.get_task_access_metadata(&id).unwrap().unwrap())
                .unwrap();
            assert!(ctx.disable_tool("long_report"));
            assert!(
                runtime
                    .task_for_request(&ctx, &id, TaskAccessAction::Get)
                    .is_err()
            );

            drop(runtime);
            drop(store);
            let reopened = FileFinalTaskStore::open(&dir).unwrap();
            assert!(
                !reopened
                    .get_task_access_metadata(&id)
                    .unwrap()
                    .unwrap()
                    .original_operation()
                    .unwrap()
                    .is_registered(),
                "a still-live same-name registration is not a restart grant"
            );
        }
    }

    fn recovered_operation_fixture(
        label: &str,
        principal: Option<Sha256Digest>,
        completed_result: Option<serde_json::Value>,
    ) -> (
        std::path::PathBuf,
        FileFinalTaskStore,
        FinalTaskSnapshot,
        usize,
    ) {
        let dir = temp_store_dir(label);
        let id = FinalTaskId::parse("reauthorization-adversarial").unwrap();
        let original_charge;
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let registration = Arc::new(());
            let (task, notification) = make_working_task(id.as_str(), Some(60_000));
            let snapshot = store
                .create_task_with_operation(
                    task,
                    notification,
                    FinalTaskWorkDescriptor::new(json!({"job":"reviewed"})).unwrap(),
                    principal,
                    FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                )
                .unwrap();
            if let Some(result) = completed_result {
                let mut base = snapshot.task().base().clone();
                base.status = FinalTaskStatus::Completed;
                let completed = FinalTask::Completed {
                    base,
                    result: serde_json::from_value(result).unwrap(),
                };
                store
                    .replace_task(completed.clone(), final_task_notification(&completed))
                    .unwrap();
            }
            original_charge = store.retained_payload_bytes();
        }
        let store = FileFinalTaskStore::open(&dir).unwrap();
        let snapshot = store.get_task_snapshot(&id).unwrap().unwrap();
        (dir, store, snapshot, original_charge)
    }

    fn assert_reauthorization_preserves_state(
        store: &FileFinalTaskStore,
        expected: &FinalTaskSnapshot,
        dir: &Path,
        before_disk: &[u8],
        before_charge: usize,
    ) {
        // Read without maintenance so an expired record can also prove that a
        // rejected authorization did not silently remove or rewrite its state.
        let current = {
            let state = store.inner.state.lock().unwrap();
            super::super::committed_in_memory_final_task_snapshot(
                &state,
                &expected.task().base().task_id,
            )
            .unwrap()
        };
        assert_eq!(current.generation(), expected.generation());
        assert_eq!(
            current.creation_generation(),
            expected.creation_generation()
        );
        assert_eq!(
            current.authenticated_principal(),
            expected.authenticated_principal()
        );
        assert_eq!(current.original_operation(), expected.original_operation());
        assert!(super::super::final_tasks_match_exactly(current.task(), expected.task()).unwrap());
        assert_eq!(store.retained_payload_bytes(), before_charge);
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            before_disk
        );
    }

    #[test]
    fn reauthorization_rejects_forged_snapshot_authority_and_payload() {
        let principal = Some(Sha256Digest::from_bytes([31; 32]));
        let (dir, store, recovered, original_charge) =
            recovered_operation_fixture("reauthorization-snapshot", principal, None);
        assert_eq!(store.retained_payload_bytes(), original_charge);
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let registration = Arc::new(());
        let operation = FinalTaskOperation::for_tool("long_report", &registration).unwrap();
        let mut altered_base = recovered.task().base().clone();
        altered_base.status_message = Some("unreviewed replacement".to_owned());
        let altered_payload =
            FinalTaskSnapshot::new(FinalTask::Working(altered_base), recovered.generation())
                .with_creation_generation(recovered.creation_generation())
                .with_authenticated_principal(principal)
                .with_original_operation(recovered.original_operation().cloned());

        for forged in [
            recovered
                .clone()
                .with_authenticated_principal(Some(Sha256Digest::from_bytes([32; 32]))),
            recovered.clone().with_creation_generation(0),
            recovered.clone().with_original_operation(None),
            altered_payload,
        ] {
            assert!(
                store
                    .reauthorize_recovered_operation(&forged, operation.clone())
                    .unwrap()
                    .is_none()
            );
            assert_reauthorization_preserves_state(
                &store,
                &recovered,
                &dir,
                &before_disk,
                original_charge,
            );
        }

        let admitted = store
            .reauthorize_recovered_operation(&recovered, operation)
            .unwrap()
            .unwrap();
        assert!(admitted.generation() > recovered.generation());
        assert!(
            super::super::final_tasks_match_exactly(admitted.task(), recovered.task()).unwrap()
        );
        assert_eq!(admitted.authenticated_principal(), principal);
    }

    #[test]
    fn reauthorization_refuses_mismatched_dead_and_already_live_registrations() {
        let (dir, store, recovered, charge) =
            recovered_operation_fixture("reauthorization-registration", None, None);
        let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let registration = Arc::new(());
        let wrong_name = FinalTaskOperation::for_tool("another_report", &registration).unwrap();
        let dead_registration = Arc::new(());
        let dead = FinalTaskOperation::for_tool("long_report", &dead_registration).unwrap();
        drop(dead_registration);
        for rejected in [wrong_name, dead] {
            assert!(
                store
                    .reauthorize_recovered_operation(&recovered, rejected)
                    .is_err()
            );
            assert_reauthorization_preserves_state(&store, &recovered, &dir, &before_disk, charge);
        }

        let admitted = store
            .reauthorize_recovered_operation(
                &recovered,
                FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
            )
            .unwrap()
            .unwrap();
        let admitted_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let replacement_registration = Arc::new(());
        assert!(
            store
                .reauthorize_recovered_operation(
                    &admitted,
                    FinalTaskOperation::for_tool("long_report", &replacement_registration).unwrap(),
                )
                .is_err()
        );
        assert_reauthorization_preserves_state(&store, &admitted, &dir, &admitted_disk, charge);
    }

    #[test]
    fn reauthorization_cannot_replace_an_active_worker_lease() {
        for has_lease in [false, true] {
            let (dir, store, recovered, _) =
                recovered_operation_fixture("reauthorization-lease", None, None);
            if has_lease {
                store
                    .take_initial_work_handoff_for_owner_if_current(&recovered, "active-worker")
                    .unwrap()
                    .unwrap();
            }
            let current = store
                .get_task_snapshot(&recovered.task().base().task_id)
                .unwrap()
                .unwrap();
            let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let charge = store.retained_payload_bytes();
            let registration = Arc::new(());
            let admitted = store
                .reauthorize_recovered_operation(
                    &current,
                    FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                )
                .unwrap();
            assert_eq!(admitted.is_some(), !has_lease);
            if has_lease {
                assert_reauthorization_preserves_state(
                    &store,
                    &current,
                    &dir,
                    &before_disk,
                    charge,
                );
                assert!(
                    store
                        .inner
                        .state
                        .lock()
                        .unwrap()
                        .handoff_leases
                        .contains_key(&current.task().base().task_id)
                );
            }
        }
    }

    #[test]
    fn reauthorization_does_not_revive_expired_retention() {
        for elapsed_ms in [99, 100] {
            let dir = temp_store_dir("reauthorization-retention");
            let elapsed = Arc::new(AtomicU64::new(0));
            let origin = Instant::now();
            let open_store = || {
                let monotonic_elapsed = Arc::clone(&elapsed);
                let persisted_elapsed = Arc::clone(&elapsed);
                FileFinalTaskStore::open_with_clocks(
                    &dir,
                    FileFinalTaskStoreConfig::default(),
                    Arc::new(move || {
                        origin
                            + StdDuration::from_millis(
                                monotonic_elapsed.load(AtomicOrdering::SeqCst),
                            )
                    }),
                    Arc::new(|| Ok(FinalTaskTimestamp::parse("2090-07-28T12:00:00.000Z").unwrap())),
                    Arc::new(
                        move || Ok(1_000_000 + persisted_elapsed.load(AtomicOrdering::SeqCst)),
                    ),
                )
                .unwrap()
            };
            let id = FinalTaskId::parse("reauthorization-expiry").unwrap();
            {
                let store = open_store();
                let registration = Arc::new(());
                let (task, notification) = make_working_task(id.as_str(), Some(100));
                let created = store
                    .create_task_with_operation(
                        task,
                        notification,
                        FinalTaskWorkDescriptor::new(json!({"job":"retained-result"})).unwrap(),
                        None,
                        FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                    )
                    .unwrap();
                let mut base = created.task().base().clone();
                base.status = FinalTaskStatus::Completed;
                let completed = FinalTask::Completed {
                    base,
                    result: serde_json::from_value(json!({"content":[]})).unwrap(),
                };
                store
                    .replace_task(completed.clone(), final_task_notification(&completed))
                    .unwrap();
            }
            let store = open_store();
            let recovered = store.get_task_snapshot(&id).unwrap().unwrap();
            let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let charge = store.retained_payload_bytes();
            elapsed.store(elapsed_ms, AtomicOrdering::SeqCst);
            let registration = Arc::new(());
            let admitted = store
                .reauthorize_recovered_operation(
                    &recovered,
                    FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
                )
                .unwrap();
            assert_eq!(admitted.is_some(), elapsed_ms < 100);
            if elapsed_ms == 100 {
                assert_reauthorization_preserves_state(
                    &store,
                    &recovered,
                    &dir,
                    &before_disk,
                    charge,
                );
            }
        }
    }

    #[test]
    fn reauthorization_validates_retained_result_against_current_output_schema() {
        for answer in [7, 8] {
            let (dir, store, recovered, charge) = recovered_operation_fixture(
                "reauthorization-output-schema",
                None,
                Some(json!({"content":[],"structuredContent":{"answer":answer}})),
            );
            let before_disk = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let registration = Arc::new(());
            let output_schema = Arc::new(
                fastmcp_protocol::admit_final_schema(json!({
                    "type":"object",
                    "properties":{"answer":{"const":7}},
                    "required":["answer"],
                    "additionalProperties":false
                }))
                .unwrap(),
            );
            let admitted = store.reauthorize_recovered_operation(
                &recovered,
                FinalTaskOperation::for_tool_with_output_schema(
                    "long_report",
                    &registration,
                    Some(output_schema),
                )
                .unwrap(),
            );
            if answer == 7 {
                let admitted = admitted.unwrap().unwrap();
                assert!(admitted.generation() > recovered.generation());
                assert!(
                    super::super::final_tasks_match_exactly(admitted.task(), recovered.task())
                        .unwrap()
                );
            } else {
                assert!(admitted.is_err());
                assert_reauthorization_preserves_state(
                    &store,
                    &recovered,
                    &dir,
                    &before_disk,
                    charge,
                );
            }
        }
    }

    #[test]
    fn reauthorized_task_still_requires_its_live_registration() {
        let (_, store, recovered, _) =
            recovered_operation_fixture("reauthorization-lifetime", None, None);
        let store = Arc::new(store);
        let runtime = FinalTaskRuntime::new(
            store.clone(),
            FinalTaskRuntimeConfig::new(60_000, Some(5)).unwrap(),
            Arc::new(|_| {}),
        );
        let ctx = fastmcp_core::McpContext::with_state(
            Cx::for_testing(),
            1,
            fastmcp_core::SessionState::new(),
        );
        let id = &recovered.task().base().task_id;
        let registration = Arc::new(());
        store
            .reauthorize_recovered_operation(
                &recovered,
                FinalTaskOperation::for_tool("long_report", &registration).unwrap(),
            )
            .unwrap()
            .unwrap();
        runtime
            .task_for_request(&ctx, id, TaskAccessAction::Get)
            .unwrap();
        runtime
            .authorize_task_execution(&store.get_task_access_metadata(id).unwrap().unwrap())
            .unwrap();

        drop(registration);
        assert!(
            runtime
                .task_for_request(&ctx, id, TaskAccessAction::Get)
                .is_err()
        );
        assert!(
            runtime
                .authorize_task_execution(&store.get_task_access_metadata(id).unwrap().unwrap(),)
                .is_err()
        );
    }

    #[test]
    fn durable_tasks_survive_drop_and_reopen_with_principal_and_work_intact() {
        let dir = temp_store_dir("survive-restart");
        let principal = sha256_bounded(b"principal:alice", 64).unwrap();
        let reg = Arc::new(());
        let op = FinalTaskOperation::for_tool("long_report", &reg).unwrap();
        let (task, notif) = make_working_task("durable-1", Some(60_000));
        let descriptor = FinalTaskWorkDescriptor::new(json!({"job": "quarterly"})).unwrap();

        let created_gen;
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let snap = store
                .create_task_with_operation(task, notif, descriptor.clone(), Some(principal), op)
                .unwrap();
            created_gen = snap.generation();
            assert_eq!(store.task_count(), 1);
            assert_eq!(
                store
                    .persisted_original_operation_tool_name(
                        &FinalTaskId::parse("durable-1").unwrap()
                    )
                    .unwrap()
                    .as_deref(),
                Some("long_report")
            );
        }

        // Reopen fresh instance (simulating process restart).
        let reopened = FileFinalTaskStore::open(&dir).unwrap();
        let id = FinalTaskId::parse("durable-1").unwrap();
        assert_eq!(reopened.task_count(), 1);
        let snap = reopened.get_task_snapshot(&id).unwrap().unwrap();
        assert_eq!(snap.generation(), created_gen);
        assert_eq!(snap.creation_generation(), created_gen);
        assert_eq!(snap.authenticated_principal(), Some(principal));
        assert!(matches!(snap.task(), FinalTask::Working(_)));
        assert_eq!(
            reopened
                .work_descriptor_if_current(&snap)
                .unwrap()
                .unwrap()
                .as_value(),
            descriptor.as_value()
        );
        assert_eq!(
            reopened
                .persisted_original_operation_tool_name(&id)
                .unwrap()
                .as_deref(),
            Some("long_report")
        );
        let recovered = reopened.next_initial_work_snapshot().unwrap().unwrap();
        assert_eq!(recovered.task().base().task_id, id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn durable_multi_round_lifecycle_and_crash_fencing_across_restarts() {
        let dir = temp_store_dir("multi-round-crash");
        let id = FinalTaskId::parse("multi-1").unwrap();
        let (task, notif) = make_working_task("multi-1", Some(120_000));
        let descriptor = FinalTaskWorkDescriptor::new(json!({"step": 1})).unwrap();

        // Phase 1: create, claim, elect worker, then CRASH without finishing.
        let crashed_gen;
        let crashed_fence;
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let snap = store
                .create_task_with_work(task, notif, descriptor.clone())
                .unwrap();
            let claim = store
                .take_initial_work_handoff_for_owner_if_current(&snap, "worker-dead")
                .unwrap()
                .unwrap();
            assert_eq!(claim.work_descriptor.as_value(), descriptor.as_value());
            crashed_fence = store
                .begin_handoff_dispatch_for_owner_if_current(&id, snap.generation(), "worker-dead")
                .unwrap()
                .unwrap();
            crashed_gen = snap.generation();
            // Simulate process crash by dropping store without completing or restoring.
        }

        // Phase 2: restart -> stale crashed generation/fence must be rejected,
        // work is immediately recoverable, attempt count (=1) was NOT reset.
        let waiting_snap;
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let snap = store.get_task_snapshot(&id).unwrap().unwrap();
            assert!(
                snap.generation() > crashed_gen,
                "crash recovery must bump generation to fence dead worker"
            );
            let budget = store
                .task_execution_budget_if_current(&snap)
                .unwrap()
                .unwrap();
            assert_eq!(
                budget.attempts(),
                1,
                "spent attempts must survive crash without resetting"
            );
            // Dead worker with stale fence cannot mutate the task.
            let stale = FinalTaskSnapshot::new(snap.task().clone(), crashed_gen);
            assert!(
                !store
                    .finish_handoff_dispatch_for_owner_if_current(
                        &id,
                        crashed_gen,
                        "worker-dead",
                        crashed_fence,
                    )
                    .unwrap()
            );
            assert!(
                store
                    .take_initial_work_handoff_for_owner_if_current(&stale, "worker-new")
                    .unwrap()
                    .is_none()
            );

            // Live replacement worker recovers work, transitions to input_required.
            let claim = store
                .take_initial_work_handoff_for_owner_if_current(&snap, "worker-new")
                .unwrap()
                .unwrap();
            let fence = store
                .begin_handoff_dispatch_for_owner_if_current(&id, claim.generation, "worker-new")
                .unwrap()
                .unwrap();
            assert!(fence > crashed_fence);

            let mut waiting_base = snap.task().base().clone();
            waiting_base.status = FinalTaskStatus::InputRequired;
            let waiting_task = FinalTask::InputRequired {
                base: waiting_base,
                input_requests: serde_json::from_value(json!({
                    "confirm": {"method": "roots/list"}
                }))
                .unwrap(),
            };
            waiting_snap = store
                .replace_task_and_clear_input_for_handoff_if_current(
                    &snap,
                    "worker-new",
                    fence,
                    false,
                    waiting_task.clone(),
                    final_task_notification(&waiting_task),
                )
                .unwrap()
                .unwrap();
            assert!(matches!(
                waiting_snap.task(),
                FinalTask::InputRequired { .. }
            ));

            // Client submits accepted input before a second restart.
            let mut resumed_base = waiting_snap.task().base().clone();
            resumed_base.status = FinalTaskStatus::Working;
            let resumed_task = FinalTask::Working(resumed_base);
            let inputs: FinalTaskInputResponses =
                serde_json::from_value(json!({"confirm": {"roots": []}})).unwrap();
            let updated = store
                .replace_task_and_append_input_if_current(
                    &waiting_snap,
                    resumed_task.clone(),
                    final_task_notification(&resumed_task),
                    inputs,
                )
                .unwrap()
                .unwrap();
            assert!(matches!(updated.task(), FinalTask::Working(_)));
        }

        // Phase 3: restart #2 -> accepted input survives and worker completes task.
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let snap = store.next_accepted_input_snapshot().unwrap().unwrap();
            assert_eq!(snap.task().base().task_id, id);
            let claim = store
                .take_input_handoff_for_owner_if_current(&snap, "worker-final")
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_value(&claim.input_responses).unwrap(),
                json!({"confirm": {"roots": []}})
            );
            let fence = store
                .begin_handoff_dispatch_for_owner_if_current(&id, claim.generation, "worker-final")
                .unwrap()
                .unwrap();
            let mut done_base = snap.task().base().clone();
            done_base.status = FinalTaskStatus::Completed;
            let done_task = FinalTask::Completed {
                base: done_base,
                result: serde_json::from_value(json!({
                    "content": [{"type": "text", "text": "durable result"}]
                }))
                .unwrap(),
            };
            let committed = store
                .replace_task_and_clear_input_for_handoff_if_current(
                    &snap,
                    "worker-final",
                    fence,
                    false,
                    done_task.clone(),
                    final_task_notification(&done_task),
                )
                .unwrap()
                .unwrap();
            assert!(matches!(committed.task(), FinalTask::Completed { .. }));
        }

        // Phase 4: restart #3 -> terminal result & input-key history persist.
        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let done = store.get_task(&id).unwrap().unwrap();
            assert!(matches!(done, FinalTask::Completed { .. }));
            assert!(
                serde_json::to_string(&done)
                    .unwrap()
                    .contains("durable result")
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_with_pending_cancellation_intent_retires_task_to_cancelled_on_recovery() {
        let dir = temp_store_dir("cancel-crash");
        let id = FinalTaskId::parse("cancel-1").unwrap();
        let (task, notif) = make_working_task("cancel-1", Some(120_000));
        let descriptor = FinalTaskWorkDescriptor::new(json!({"op": "work"})).unwrap();

        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let snap = store
                .create_task_with_work(task, notif, descriptor)
                .unwrap();
            let _claim = store
                .take_initial_work_handoff_for_owner_if_current(&snap, "worker-1")
                .unwrap()
                .unwrap();
            let _fence = store
                .begin_handoff_dispatch_for_owner_if_current(&id, snap.generation(), "worker-1")
                .unwrap()
                .unwrap();
            let mut cancel_base = snap.task().base().clone();
            cancel_base.status = FinalTaskStatus::Cancelled;
            let cancel_task = FinalTask::Cancelled(cancel_base);
            let active = store
                .request_cancellation_and_clear_input_if_current(
                    &snap,
                    cancel_task.clone(),
                    final_task_notification(&cancel_task),
                )
                .unwrap()
                .unwrap();
            // Elected worker exists, so cancellation intent was recorded while still Working.
            assert!(matches!(active.task(), FinalTask::Working(_)));
            assert!(store.is_cancellation_requested(&id).unwrap());
            // Crash without worker finalizing cancellation.
        }

        let recovered = FileFinalTaskStore::open(&dir).unwrap();
        let task = recovered.get_task(&id).unwrap().unwrap();
        assert!(
            matches!(task, FinalTask::Cancelled(_)),
            "crashed working task with pending cancellation must atomically retire to Cancelled"
        );
        assert!(recovered.next_initial_work_snapshot().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn elapsed_offline_ttl_reclaims_expired_tasks_and_retention_audit_survives_restart() {
        let dir = temp_store_dir("ttl-and-audit");
        let unix_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
        let clock_ms = Arc::clone(&unix_ms);
        let mk_clock = move || {
            let c = Arc::clone(&clock_ms);
            Arc::new(move || Ok(c.load(AtomicOrdering::SeqCst)))
        };

        let short_id = FinalTaskId::parse("short-ttl").unwrap();
        let done_id = FinalTaskId::parse("reclaimed-done").unwrap();
        let reclaimed_receipt;

        {
            let store = FileFinalTaskStore::open_with_clocks(
                &dir,
                FileFinalTaskStoreConfig::default(),
                Arc::new(Instant::now),
                Arc::new(final_task_timestamp),
                mk_clock(),
            )
            .unwrap();
            let (short_task, short_notif) = make_working_task("short-ttl", Some(5_000));
            store.create_task(short_task, short_notif).unwrap();

            let (done_task, done_notif) = make_working_task("reclaimed-done", None);
            let mut done_base = done_task.base().clone();
            done_base.status = FinalTaskStatus::Cancelled;
            let terminal = FinalTask::Cancelled(done_base);
            let _ = done_notif;
            store
                .create_task(terminal.clone(), final_task_notification(&terminal))
                .unwrap();
            let snap = store.get_task_snapshot(&done_id).unwrap().unwrap();
            let cx = Cx::for_testing();
            let rec = store
                .reclaim_terminal_task_if_current(
                    &cx,
                    &done_id,
                    snap.generation(),
                    TaskRetentionReason::OperatorRequest,
                )
                .unwrap();
            reclaimed_receipt = match rec {
                TaskRetentionReclamation::Reclaimed(receipt) => receipt,
                other => panic!("expected Reclaimed, got {other:?}"),
            };
        }

        // Advance wall clock 10 seconds offline (past short-ttl's 5s TTL, well inside audit retention).
        unix_ms.fetch_add(10_000, AtomicOrdering::SeqCst);

        let reopened = FileFinalTaskStore::open_with_clocks(
            &dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(Instant::now),
            Arc::new(final_task_timestamp),
            mk_clock(),
        )
        .unwrap();
        assert!(
            reopened.get_task(&short_id).unwrap().is_none(),
            "task whose TTL expired offline must not be resurrected"
        );
        assert!(
            reopened
                .persisted_original_operation_tool_name(&short_id)
                .unwrap()
                .is_none(),
            "reclaimed offline-expired task must not leak persisted tool names"
        );
        let cx = Cx::for_testing();
        // Repeating reclamation after restart returns idempotent AlreadyReclaimed with original receipt!
        let repeat = reopened
            .reclaim_terminal_task_if_current(
                &cx,
                &done_id,
                reclaimed_receipt.generation(),
                TaskRetentionReason::SubjectRemoved,
            )
            .unwrap();
        match repeat {
            TaskRetentionReclamation::AlreadyReclaimed(receipt) => {
                assert_eq!(receipt.sequence(), reclaimed_receipt.sequence());
                assert_eq!(receipt.reason(), TaskRetentionReason::OperatorRequest);
            }
            other => panic!("expected AlreadyReclaimed after restart, got {other:?}"),
        }
        let audit = reopened.task_retention_audit(&cx, None, 10).unwrap();
        assert_eq!(audit.records().len(), 1);
        assert_eq!(audit.records()[0].sequence(), reclaimed_receipt.sequence());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn open_with_test_clocks(
        dir: &Path,
        now: &Arc<Mutex<Instant>>,
        unix_ms: &Arc<AtomicU64>,
    ) -> McpResult<FileFinalTaskStore> {
        let now = Arc::clone(now);
        let unix_ms = Arc::clone(unix_ms);
        FileFinalTaskStore::open_with_clocks(
            dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(move || *now.lock().unwrap()),
            Arc::new(final_task_timestamp),
            Arc::new(move || Ok(unix_ms.load(AtomicOrdering::SeqCst))),
        )
    }

    #[cfg(unix)]
    fn read_persisted_state(dir: &Path) -> DurableStoreStateV1 {
        let bytes = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let envelope: DurableStoreEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
        serde_json::from_str(&envelope.payload_json).unwrap()
    }

    #[cfg(unix)]
    fn private_store_dir(label: &str) -> std::path::PathBuf {
        use std::os::unix::fs::DirBuilderExt;

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("task-{label}-{}-{seed}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn durable_restart_refuses_invalid_lifetimes() {
        let dir = private_store_dir("limits");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        let (task, notification) = make_working_task("limited", Some(1_000));
        store.create_task(task, notification).unwrap();
        drop(store);
        let original = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        unix_ms.store(999, AtomicOrdering::SeqCst);
        assert!(open_with_test_clocks(&dir, &now, &unix_ms).is_err());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), original);

        // Even one ms of downtime would disguise a one-ms overrun if the
        // reader applied elapsed time before checking the saved limits.
        unix_ms.store(1_001, AtomicOrdering::SeqCst);
        let good = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert_eq!(good.task_count(), 1);
        drop(good);
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), original);
        for defect in ["version", "checksum", "ttl", "unlimited", "total", "absent"] {
            let mut envelope: DurableStoreEnvelopeV1 = serde_json::from_slice(&original).unwrap();
            let mut state: serde_json::Value =
                serde_json::from_str(&envelope.payload_json).unwrap();
            let task = &mut state["tasks"][0];
            match defect {
                "version" => envelope.format_version += 1,
                "checksum" | "ttl" => task["remaining_retention_ms"] = json!(1_001),
                "unlimited" => task["remaining_retention_ms"] = json!(null),
                "total" => {
                    let limit = task["execution_total_limit_ms"].as_u64().unwrap();
                    task["execution_remaining_total_ms"] = json!(limit + 1);
                }
                "absent" => task["execution_remaining_total_ms"] = json!(null),
                _ => unreachable!(),
            }
            if defect != "version" {
                envelope.payload_json = serde_json::to_string(&state).unwrap();
                if defect != "checksum" {
                    let digest =
                        sha256_bounded(envelope.payload_json.as_bytes(), HARD_MAX_STATE_FILE_BYTES)
                            .unwrap();
                    envelope.payload_sha256_hex = encode_hex_lower(digest.as_bytes());
                }
            }
            let damaged = private_store_dir(defect);
            let path = damaged.join(STATE_FILE_NAME);
            let bytes = serde_json::to_vec(&envelope).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            let error = open_with_test_clocks(&damaged, &now, &unix_ms)
                .err()
                .unwrap();
            let expected = match defect {
                "version" => "unsupported",
                "checksum" => "integrity check failed",
                "absent" => "typed decoding",
                _ => "remaining lifetime",
            };
            assert!(error.message.contains(expected), "{defect}: {error}");
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        for (total, attempt) in [(999, 1_000), (1_000, 999), (1_000, 1_000)] {
            let execution_limits = FinalTaskExecutionLimits::new(
                StdDuration::from_micros(total),
                StdDuration::from_micros(attempt),
                1,
            )
            .unwrap();
            let config = FileFinalTaskStoreConfig {
                execution_limits,
                ..FileFinalTaskStoreConfig::default()
            };
            let result = FileFinalTaskStore::open_with_config(private_store_dir("micros"), config);
            assert_eq!(result.is_ok(), total == 1_000 && attempt == 1_000);
        }
    }

    #[cfg(unix)]
    #[test]
    fn restart_applies_cancellation_while_waiting_for_input() {
        let dir = private_store_dir("waiting");
        let now = Arc::new(Mutex::new(Instant::now()));
        let wall = Arc::new(AtomicU64::new(1_000));
        let store = open_with_test_clocks(&dir, &now, &wall).unwrap();
        for name in ["stop", "keep"] {
            let (task, _) = make_working_task(name, Some(60_000));
            let mut base = task.base().clone();
            base.status = FinalTaskStatus::InputRequired;
            let waiting = FinalTask::InputRequired {
                base,
                input_requests: serde_json::from_value(json!({
                    "confirm": {"method": "roots/list"}
                }))
                .unwrap(),
            };
            let notification = final_task_notification(&waiting);
            store.create_task(waiting, notification).unwrap();
        }
        let stop = FinalTaskId::parse("stop").unwrap();
        let keep = FinalTaskId::parse("keep").unwrap();
        store.request_cancellation(&stop).unwrap();
        let pending = store.get_task_snapshot(&stop).unwrap().unwrap();
        let sibling = store.get_task_snapshot(&keep).unwrap().unwrap();
        assert!(matches!(pending.task(), FinalTask::InputRequired { .. }));
        assert!(store.is_cancellation_requested(&stop).unwrap());
        drop(store);

        for _ in 0..2 {
            let reopened = open_with_test_clocks(&dir, &now, &wall).unwrap();
            let retired = reopened.get_task_snapshot(&stop).unwrap().unwrap();
            assert!(matches!(retired.task(), FinalTask::Cancelled(_)));
            assert_eq!(retired.generation(), pending.generation() + 1);
            assert_eq!(retired.creation_generation(), pending.creation_generation());
            assert!(!reopened.is_cancellation_requested(&stop).unwrap());
            let notification = reopened.latest_notification(&stop).unwrap();
            ensure_final_task_notification_matches_task(retired.task(), &notification).unwrap();
            let untouched = reopened.get_task_snapshot(&keep).unwrap().unwrap();
            assert_eq!(untouched.generation(), sibling.generation());
            assert!(
                super::super::final_tasks_match_exactly(untouched.task(), sibling.task()).unwrap()
            );
        }
    }

    // A reproducible transaction with an audit receipt, an expiring record
    // and a dispatched worker that acknowledged cancellation before it died.
    #[cfg(unix)]
    fn maintenance_fixture(dir: &Path, elapsed: &Arc<AtomicU64>) -> FileFinalTaskStore {
        let base = Instant::now();
        let timer = Arc::clone(elapsed);
        let wall = Arc::clone(elapsed);
        let store = FileFinalTaskStore::open_with_clocks(
            dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(move || base + StdDuration::from_millis(timer.load(AtomicOrdering::SeqCst))),
            Arc::new(|| Ok(FinalTaskTimestamp::parse("2090-07-28T12:00:00.000Z").unwrap())),
            Arc::new(move || Ok(1_000 + wall.load(AtomicOrdering::SeqCst))),
        )
        .unwrap();
        let (task, _) = make_working_task("audit", None);
        let mut base = task.base().clone();
        base.status = FinalTaskStatus::Cancelled;
        let terminal = FinalTask::Cancelled(base);
        store
            .create_task(terminal.clone(), final_task_notification(&terminal))
            .unwrap();
        let id = &terminal.base().task_id;
        let retired = store.get_task_snapshot(id).unwrap().unwrap();
        let receipt = store
            .reclaim_terminal_task_if_current(
                &Cx::for_testing(),
                id,
                retired.generation(),
                TaskRetentionReason::OperatorRequest,
            )
            .unwrap();
        assert!(matches!(receipt, TaskRetentionReclamation::Reclaimed(_)));
        let (short, notification) = make_working_task("short", Some(30_000));
        store.create_task(short, notification).unwrap();
        let (task, notification) = make_working_task("worker", Some(60_000));
        let work = FinalTaskWorkDescriptor::new(json!({"job":"restart"})).unwrap();
        let snapshot = store
            .create_task_with_work(task, notification, work)
            .unwrap();
        let id = &snapshot.task().base().task_id;
        let _claim = store
            .take_initial_work_handoff_for_owner_if_current(&snapshot, "old")
            .unwrap()
            .unwrap();
        store
            .begin_handoff_dispatch_for_owner_if_current(id, snapshot.generation(), "old")
            .unwrap()
            .unwrap();
        assert!(store.request_cancellation_if_current(&snapshot).unwrap());
        assert!(store.is_cancellation_requested(id).unwrap());
        store
    }

    #[cfg(unix)]
    fn check_maintenance_restart(dir: &Path) {
        let base = Instant::now();
        let now = Arc::new(Mutex::new(base));
        let wall = Arc::new(AtomicU64::new(31_001));
        let store = open_with_test_clocks(dir, &now, &wall).unwrap();
        let id = FinalTaskId::parse("worker").unwrap();
        let snapshot = store.get_task_snapshot(&id).unwrap().unwrap();
        assert!(matches!(snapshot.task(), FinalTask::Cancelled(_)));
        assert_eq!(snapshot.creation_generation(), 3);
        assert_eq!(snapshot.generation(), 4);
        assert_eq!(store.task_count(), 1);
        assert!(
            store
                .get_task(&FinalTaskId::parse("short").unwrap())
                .unwrap()
                .is_none()
        );
        assert!(!store.is_cancellation_requested(&id).unwrap());
        assert!(store.next_initial_work_snapshot().unwrap().is_none());
        let notification = store.latest_notification(&id).unwrap();
        ensure_final_task_notification_matches_task(snapshot.task(), &notification).unwrap();
        assert_eq!(
            store
                .task_retention_deadline_if_current(&id, snapshot.generation())
                .unwrap(),
            Some(FinalTaskRetentionDeadline::Finite(
                base + StdDuration::from_millis(29_999)
            )),
        );
        let budget = store
            .task_execution_budget_if_current(&snapshot)
            .unwrap()
            .unwrap();
        assert_eq!(budget.attempts(), 1);
        assert_eq!(
            budget.total_deadline(),
            base + StdDuration::from_millis(86_369_999)
        );
        let audit = store
            .task_retention_audit(&Cx::for_testing(), None, 2)
            .unwrap();
        assert_eq!(audit.records().len(), 1);
        assert_eq!(audit.records()[0].sequence(), 1);
        assert_eq!(
            audit.records()[0].reason(),
            TaskRetentionReason::OperatorRequest
        );
        let bytes = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let charge = store.retained_payload_bytes();
        assert!(charge > 0);
        assert!(store.request_cancellation(&id).is_err());
        assert!(store.request_cancellation_if_current(&snapshot).is_err());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), bytes);
        drop(store);
        let again = open_with_test_clocks(dir, &now, &wall).unwrap();
        assert_eq!(again.retained_payload_bytes(), charge);
        assert_eq!(
            again.get_task_snapshot(&id).unwrap().unwrap().generation(),
            4
        );
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn maintenance_restart_preserves_authority_and_time() {
        for fault in [
            None,
            Some(SnapshotCommitFault::BeforeRename),
            Some(SnapshotCommitFault::RenameUncertain),
            Some(SnapshotCommitFault::AfterRename),
        ] {
            let dir = private_store_dir("maintenance");
            let elapsed = Arc::new(AtomicU64::new(0));
            let store = maintenance_fixture(&dir, &elapsed);
            let before = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let missing = FinalTaskId::parse("missing").unwrap();
            elapsed.store(29_999, AtomicOrdering::SeqCst);
            assert!(store.is_cancellation_requested(&missing).is_err());
            assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), before);
            *store.persist_fault.lock().unwrap() = fault;
            elapsed.store(30_000, AtomicOrdering::SeqCst);
            let error = store.is_cancellation_requested(&missing).unwrap_err();
            assert_eq!(error.message.contains("Task not found"), fault.is_none());
            let id = FinalTaskId::parse("worker").unwrap();
            if fault.is_some() {
                assert!(store.get_task_snapshot(&id).is_err());
                assert!(store.latest_notification(&id).is_none());
                assert!(store.next_initial_work_snapshot().is_err());
                assert!(store.reauthorization_page(None, 1).is_err());
            }
            let after = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            assert_eq!(
                after != before,
                matches!(fault, None | Some(SnapshotCommitFault::AfterRename))
            );
            drop(store);
            check_maintenance_restart(&dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn task_process_death_boundaries() -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;

        const CHILD: &str = "FASTMCP_MAINTENANCE_CHILD_DIR";
        const CHECKPOINT: &str = "FASTMCP_MAINTENANCE_CHECKPOINT";
        let elapsed = Arc::new(AtomicU64::new(0));
        let missing = FinalTaskId::parse("absent").unwrap();
        if let Some(root) = std::env::var_os(CHILD) {
            let dir = Path::new(&root).join("writer");
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let store = maintenance_fixture(&dir, &elapsed);
            let checkpoint = std::env::var(CHECKPOINT).unwrap();
            *store.persist_fault.lock().unwrap() = match checkpoint.as_str() {
                "staged" => Some(SnapshotCommitFault::ExitBeforeRename),
                "replaced" => Some(SnapshotCommitFault::ExitAfterRename),
                "returned" => None,
                _ => unreachable!(),
            };
            elapsed.store(30_000, AtomicOrdering::SeqCst);
            let error = store.is_cancellation_requested(&missing).unwrap_err();
            assert!(error.message.contains("Task not found"));
            std::process::exit(73);
        }

        // Frozen clocks and identifiers make the *entire* envelope reproducible.
        // No field from the interrupted writer supplies the expected state.
        let reference = private_store_dir("reference");
        let store = maintenance_fixture(&reference, &elapsed);
        let before = std::fs::read(reference.join(STATE_FILE_NAME)).unwrap();
        elapsed.store(30_000, AtomicOrdering::SeqCst);
        assert!(store.is_cancellation_requested(&missing).is_err());
        let after = std::fs::read(reference.join(STATE_FILE_NAME)).unwrap();
        assert_ne!(before, after);
        drop(store);
        check_maintenance_restart(&reference);

        for (checkpoint, code, expected) in [
            ("staged", 71, &before),
            ("replaced", 72, &after),
            ("returned", 73, &after),
        ] {
            let root = private_store_dir(checkpoint);
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tasks::file_store::tests::task_process_death_boundaries",
                ])
                .env(CHILD, &root)
                .env(CHECKPOINT, checkpoint)
                .stdin(std::process::Stdio::null())
                .stdout(StdFile::create_new(root.join("stdout")).unwrap())
                .stderr(StdFile::create_new(root.join("stderr")).unwrap())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + StdDuration::from_secs(15);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("maintenance writer timed out at {checkpoint} in {root:?}"),
                    ));
                }
                std::thread::yield_now();
            };
            assert_eq!(status.code(), Some(code), "{checkpoint} {root:?}");
            let dir = root.join("writer");
            let actual = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let hash = sha256_bounded(&actual, HARD_MAX_STATE_FILE_BYTES).unwrap();
            eprintln!(
                "checkpoint={checkpoint} root={root:?} exit={code} elapsed_ms=30000 wall_ms=31000 sha256={}",
                encode_hex_lower(hash.as_bytes()),
            );
            assert_eq!(&actual, expected, "{checkpoint}");
            check_maintenance_restart(&dir);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unchanged_reads_and_heartbeats_do_not_write_snapshots() {
        let dir = temp_store_dir("unchanged-reads");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        let id = FinalTaskId::parse("read-without-maintenance").unwrap();
        let (task, notification) = make_working_task(id.as_str(), None);
        let descriptor = FinalTaskWorkDescriptor::new(json!({"job":"poll"})).unwrap();
        let snapshot = store
            .create_task_with_work(task, notification, descriptor)
            .unwrap();
        let _claim = store
            .take_initial_work_handoff_for_owner_if_current(&snapshot, "runner")
            .unwrap()
            .unwrap();
        let fence = store
            .begin_handoff_dispatch_for_owner_if_current(&id, snapshot.generation(), "runner")
            .unwrap()
            .unwrap();
        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let writes = store.write_seq.load(AtomicOrdering::Relaxed);
        store.set_fail_next_persist(true);

        *now.lock().unwrap() += StdDuration::from_secs(1);
        unix_ms.fetch_add(1_000, AtomicOrdering::SeqCst);
        for _ in 0..3 {
            assert!(store.get_task(&id).unwrap().is_some());
            assert_eq!(
                store.get_task_snapshot(&id).unwrap().unwrap().generation(),
                snapshot.generation()
            );
            assert!(store.latest_notification(&id).is_some());
            assert!(
                store
                    .work_descriptor_if_current(&snapshot)
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .task_execution_budget_if_current(&snapshot)
                    .unwrap()
                    .is_some()
            );
            assert!(!store.is_cancellation_requested(&id).unwrap());
            assert!(
                store
                    .renew_handoff_dispatch_if_current(&id, snapshot.generation(), "runner", fence)
                    .unwrap()
            );
        }
        assert_eq!(store.write_seq.load(AtomicOrdering::Relaxed), writes);
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        assert!(
            *store.persist_fault.lock().unwrap() == Some(SnapshotCommitFault::BeforeStage),
            "an unchanged read must not even attempt snapshot persistence"
        );
        assert!(!*store.tx_lock.lock().unwrap());

        // The still-pending fault is consumed by a real write, whose existing
        // pre-rename rollback contract remains independently usable.
        assert!(store.request_cancellation(&id).is_err());
        assert!(!store.is_cancellation_requested(&id).unwrap());
        assert!(!*store.tx_lock.lock().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn read_maintenance_commits_lease_fences_and_exact_cancellation_state() {
        for (cancel, notification_first) in [(false, false), (true, false), (true, true)] {
            let dir = temp_store_dir("read-fence-restart");
            let now = Arc::new(Mutex::new(Instant::now()));
            let unix_ms = Arc::new(AtomicU64::new(1_000));
            let timestamp = Arc::new(Mutex::new(
                FinalTaskTimestamp::parse("2090-07-28T12:00:00.000Z").unwrap(),
            ));
            let open = || {
                let now = Arc::clone(&now);
                let unix_ms = Arc::clone(&unix_ms);
                let timestamp = Arc::clone(&timestamp);
                FileFinalTaskStore::open_with_clocks(
                    &dir,
                    FileFinalTaskStoreConfig::default(),
                    Arc::new(move || *now.lock().unwrap()),
                    Arc::new(move || Ok(timestamp.lock().unwrap().clone())),
                    Arc::new(move || Ok(unix_ms.load(AtomicOrdering::SeqCst))),
                )
                .unwrap()
            };
            let store = open();
            let id = FinalTaskId::parse("read-fenced-work").unwrap();
            let (task, notification) = make_working_task(id.as_str(), None);
            let descriptor = FinalTaskWorkDescriptor::new(json!({"job":"recover"})).unwrap();
            let snapshot = store
                .create_task_with_work(task, notification, descriptor)
                .unwrap();
            let _claim = store
                .take_initial_work_handoff_for_owner_if_current(&snapshot, "runner")
                .unwrap()
                .unwrap();
            let fence = store
                .begin_handoff_dispatch_for_owner_if_current(&id, snapshot.generation(), "runner")
                .unwrap()
                .unwrap();
            let before_generation = if cancel {
                let mut base = snapshot.task().base().clone();
                base.status = FinalTaskStatus::Cancelled;
                let cancelled = FinalTask::Cancelled(base);
                store
                    .request_cancellation_and_clear_input_if_current(
                        &snapshot,
                        cancelled.clone(),
                        final_task_notification(&cancelled),
                    )
                    .unwrap()
                    .unwrap()
                    .generation()
            } else {
                snapshot.generation()
            };
            let before_bytes = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            *now.lock().unwrap() += super::super::IN_MEMORY_FINAL_TASK_HANDOFF_LEASE;
            unix_ms.fetch_add(30_000, AtomicOrdering::SeqCst);
            *timestamp.lock().unwrap() =
                FinalTaskTimestamp::parse("2090-07-28T12:00:30.000Z").unwrap();

            if notification_first {
                let notification = store.latest_notification(&id).unwrap();
                assert!(matches!(notification.params.task, FinalTask::Cancelled(_)));
                assert_ne!(
                    std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
                    before_bytes
                );
            }
            let observed = store.get_task_snapshot(&id).unwrap().unwrap();
            assert!(observed.generation() > before_generation);
            assert_eq!(matches!(observed.task(), FinalTask::Cancelled(_)), cancel);
            let persisted = read_persisted_state(&dir);
            let record = &persisted.tasks[0];
            assert_eq!(record.generation, observed.generation());
            assert!(!record.had_active_lease);
            assert!(!record.cancellation_requested);
            assert!(
                super::super::final_tasks_match_exactly(&record.task, observed.task()).unwrap()
            );
            assert!(
                !store
                    .finish_handoff_dispatch_for_owner_if_current(
                        &id,
                        snapshot.generation(),
                        "runner",
                        fence,
                    )
                    .unwrap()
            );
            let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            drop(store);

            // A restart must not re-run already-observed cancellation at a new
            // timestamp under the same generation, or allocate a second fence.
            *timestamp.lock().unwrap() =
                FinalTaskTimestamp::parse("2090-07-28T12:01:00.000Z").unwrap();
            let reopened = open();
            let recovered = reopened.get_task_snapshot(&id).unwrap().unwrap();
            assert_eq!(recovered.generation(), observed.generation());
            assert!(
                super::super::final_tasks_match_exactly(recovered.task(), observed.task()).unwrap()
            );
            assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
            assert_eq!(
                reopened.next_initial_work_snapshot().unwrap().is_some(),
                !cancel
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_lookup_still_commits_expired_task_removal() {
        let dir = temp_store_dir("failed-read-maintenance");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        let id = FinalTaskId::parse("expired-read-target").unwrap();
        let (task, notification) = make_working_task(id.as_str(), Some(1_000));
        let registration = Arc::new(());
        store
            .create_task_with_operation(
                task,
                notification,
                FinalTaskWorkDescriptor::new(json!({"job":"expire"})).unwrap(),
                None,
                FinalTaskOperation::for_tool("expired-tool", &registration).unwrap(),
            )
            .unwrap();
        assert!(
            store
                .persisted_original_operation_tool_name(&id)
                .unwrap()
                .is_some()
        );
        *now.lock().unwrap() += StdDuration::from_secs(1);
        unix_ms.fetch_add(1_000, AtomicOrdering::SeqCst);

        let error = store.is_cancellation_requested(&id).unwrap_err();
        assert!(error.message.contains("Task not found"));
        assert!(read_persisted_state(&dir).tasks.is_empty());
        assert!(store.persisted_tool_names.lock().unwrap().is_empty());
        assert_eq!(store.retained_payload_bytes(), 0);
        assert!(!*store.tx_lock.lock().unwrap());
        drop(store);
        let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert!(reopened.get_task(&id).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn audit_reads_commit_expired_receipt_pruning() {
        let dir = temp_store_dir("audit-read-maintenance");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        let id = FinalTaskId::parse("expired-audit-target").unwrap();
        let (task, _) = make_working_task(id.as_str(), None);
        let mut base = task.base().clone();
        base.status = FinalTaskStatus::Cancelled;
        let terminal = FinalTask::Cancelled(base);
        store
            .create_task(terminal.clone(), final_task_notification(&terminal))
            .unwrap();
        let snapshot = store.get_task_snapshot(&id).unwrap().unwrap();
        let cx = Cx::for_testing();
        let receipt = store
            .reclaim_terminal_task_if_current(
                &cx,
                &id,
                snapshot.generation(),
                TaskRetentionReason::OperatorRequest,
            )
            .unwrap();
        assert!(matches!(receipt, TaskRetentionReclamation::Reclaimed(_)));
        assert_eq!(read_persisted_state(&dir).retention_entries.len(), 1);
        let lifetime = store.retention_administration_policy().unwrap().lifetime();
        *now.lock().unwrap() += lifetime;
        unix_ms.fetch_add(duration_to_ms_u64(lifetime), AtomicOrdering::SeqCst);

        assert!(
            store
                .task_retention_audit(&cx, None, 10)
                .unwrap()
                .records()
                .is_empty()
        );
        assert!(read_persisted_state(&dir).retention_entries.is_empty());
        drop(store);
        let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert!(
            reopened
                .task_retention_audit(&cx, None, 10)
                .unwrap()
                .records()
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_maintenance_persistence_failures_quarantine_until_reopen() {
        for fault in [
            SnapshotCommitFault::BeforeStage,
            SnapshotCommitFault::BeforeRename,
            SnapshotCommitFault::AfterRename,
        ] {
            let dir = temp_store_dir("read-maintenance-quarantine");
            let now = Arc::new(Mutex::new(Instant::now()));
            let unix_ms = Arc::new(AtomicU64::new(1_000));
            let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
            let id = FinalTaskId::parse("quarantined-read-target").unwrap();
            let (task, notification) = make_working_task(id.as_str(), None);
            let descriptor = FinalTaskWorkDescriptor::new(json!({"job":"cancel"})).unwrap();
            let snapshot = store
                .create_task_with_work(task, notification, descriptor)
                .unwrap();
            let _claim = store
                .take_initial_work_handoff_for_owner_if_current(&snapshot, "runner")
                .unwrap()
                .unwrap();
            store
                .begin_handoff_dispatch_for_owner_if_current(&id, snapshot.generation(), "runner")
                .unwrap()
                .unwrap();
            let mut base = snapshot.task().base().clone();
            base.status = FinalTaskStatus::Cancelled;
            let cancelled = FinalTask::Cancelled(base);
            store
                .request_cancellation_and_clear_input_if_current(
                    &snapshot,
                    cancelled.clone(),
                    final_task_notification(&cancelled),
                )
                .unwrap()
                .unwrap();
            let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            *store.persist_fault.lock().unwrap() = Some(fault);
            *now.lock().unwrap() += super::super::IN_MEMORY_FINAL_TASK_HANDOFF_LEASE;
            unix_ms.fetch_add(30_000, AtomicOrdering::SeqCst);

            assert!(store.get_task_snapshot(&id).is_err());
            assert!(*store.tx_lock.lock().unwrap());
            assert!(store.get_task(&id).is_err());
            assert!(store.get_task_access_metadata(&id).is_err());
            assert!(store.next_initial_work_snapshot().is_err());
            assert!(store.request_cancellation(&id).is_err());
            assert!(store.latest_notification(&id).is_none());
            let after = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            if fault == SnapshotCommitFault::AfterRename {
                assert_ne!(after, committed);
                assert!(matches!(
                    read_persisted_state(&dir).tasks[0].task,
                    FinalTask::Cancelled(_)
                ));
            } else {
                assert_eq!(after, committed);
            }
            drop(store);

            let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
            assert!(matches!(
                reopened.get_task(&id).unwrap(),
                Some(FinalTask::Cancelled(_))
            ));
            assert!(!*reopened.tx_lock.lock().unwrap());
            assert!(!read_persisted_state(&dir).tasks[0].had_active_lease);
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_maintenance_snapshot_preparation_failure_quarantines_without_write() {
        let dir = temp_store_dir("read-preparation-quarantine");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let monotonic = Arc::clone(&now);
        let wall = Arc::clone(&unix_ms);
        let fail_clock = Arc::clone(&fail);
        let store = FileFinalTaskStore::open_with_clocks(
            &dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(move || *monotonic.lock().unwrap()),
            Arc::new(final_task_timestamp),
            Arc::new(move || {
                if fail_clock.swap(false, AtomicOrdering::SeqCst) {
                    Err(McpError::internal_error(
                        "Injected maintenance snapshot clock failure",
                    ))
                } else {
                    Ok(wall.load(AtomicOrdering::SeqCst))
                }
            }),
        )
        .unwrap();
        let id = FinalTaskId::parse("read-preparation-target").unwrap();
        let (task, notification) = make_working_task(id.as_str(), Some(1_000));
        store.create_task(task, notification).unwrap();
        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        *now.lock().unwrap() += StdDuration::from_secs(1);
        unix_ms.fetch_add(1_000, AtomicOrdering::SeqCst);
        fail.store(true, AtomicOrdering::SeqCst);

        let error = store.get_task(&id).unwrap_err();
        assert!(error.message.contains("snapshot clock failure"));
        assert!(*store.tx_lock.lock().unwrap());
        assert!(store.get_task(&id).is_err());
        assert!(store.latest_notification(&id).is_none());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        drop(store);
        let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert!(reopened.get_task(&id).unwrap().is_none());
        assert!(read_persisted_state(&dir).tasks.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn notification_clock_failure_returns_none_without_mutation_or_quarantine() {
        let dir = temp_store_dir("notification-clock-failure");
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_clock = Arc::clone(&fail);
        let store = FileFinalTaskStore::open_with_clocks(
            &dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(Instant::now),
            Arc::new(move || {
                if fail_clock.swap(false, AtomicOrdering::SeqCst) {
                    Err(McpError::internal_error(
                        "Injected notification clock failure",
                    ))
                } else {
                    final_task_timestamp()
                }
            }),
            Arc::new(system_unix_ms),
        )
        .unwrap();
        let id = FinalTaskId::parse("notification-clock-target").unwrap();
        let (task, notification) = make_working_task(id.as_str(), None);
        store.create_task(task, notification).unwrap();
        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        fail.store(true, AtomicOrdering::SeqCst);

        assert!(store.latest_notification(&id).is_none());
        assert!(!*store.tx_lock.lock().unwrap());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        assert!(store.latest_notification(&id).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn recovery_refuses_backwards_wall_time_without_changing_durable_state() {
        let dir = temp_store_dir("recovery-clock-regression");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let id = FinalTaskId::parse("clock-bound-task").unwrap();
        {
            let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
            let (task, notification) = make_working_task(id.as_str(), Some(5_000));
            store.create_task(task, notification).unwrap();
        }
        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let orphan = dir.join(format!("{STATE_TMP_PREFIX}99999.clock"));
        std::fs::write(&orphan, b"preserve-on-clock-refusal").unwrap();

        unix_ms.store(999, AtomicOrdering::SeqCst);
        let error = open_with_test_clocks(&dir, &now, &unix_ms)
            .err()
            .expect("a future-dated snapshot must not regain its saved lifetimes");
        assert!(error.message.contains("wall clock"));
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        assert_eq!(
            std::fs::read(&orphan).unwrap(),
            b"preserve-on-clock-refusal"
        );

        // Equality is valid, and the rejected attempt neither rewrites the
        // timestamp nor retains the exclusive lock.
        unix_ms.store(1_000, AtomicOrdering::SeqCst);
        let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert!(reopened.get_task(&id).unwrap().is_some());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        drop(reopened);

        unix_ms.store(6_000, AtomicOrdering::SeqCst);
        let expired = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert!(expired.get_task(&id).unwrap().is_none());
        drop(expired);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_clock_floor_tracks_commits_and_survives_unchanged_recovery() {
        let dir = temp_store_dir("snapshot-clock-floor");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(1_000));
        let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        let (first, notification) = make_working_task("clock-first", None);
        store.create_task(first, notification).unwrap();
        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let (second, notification) = make_working_task("clock-second", None);
        let second_id = second.base().task_id.clone();

        unix_ms.store(999, AtomicOrdering::SeqCst);
        assert!(
            store
                .create_task(second.clone(), notification.clone())
                .is_err()
        );
        assert!(store.get_task(&second_id).unwrap().is_none());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        assert_eq!(
            store.last_committed_unix_ms.load(AtomicOrdering::Relaxed),
            1_000
        );

        // A failed attempt at a later timestamp must not poison the commit floor.
        unix_ms.store(2_000, AtomicOrdering::SeqCst);
        *store.persist_fault.lock().unwrap() = Some(SnapshotCommitFault::BeforeRename);
        assert!(
            store
                .create_task(second.clone(), notification.clone())
                .is_err()
        );
        assert!(store.get_task(&second_id).unwrap().is_none());
        assert_eq!(
            store.last_committed_unix_ms.load(AtomicOrdering::Relaxed),
            1_000
        );
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        unix_ms.store(1_500, AtomicOrdering::SeqCst);
        store.create_task(second, notification).unwrap();
        drop(store);

        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        let (third, notification) = make_working_task("clock-third", None);
        let third_id = third.base().task_id.clone();
        unix_ms.store(1_499, AtomicOrdering::SeqCst);
        assert!(
            reopened
                .create_task(third.clone(), notification.clone())
                .is_err()
        );
        assert!(reopened.get_task(&third_id).unwrap().is_none());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);

        // An uncertain rename does not advance live authority, but reopening
        // must honor the timestamp of the replacement that actually reached disk.
        unix_ms.store(2_500, AtomicOrdering::SeqCst);
        *reopened.persist_fault.lock().unwrap() = Some(SnapshotCommitFault::AfterRename);
        assert!(reopened.create_task(third, notification).is_err());
        assert!(reopened.get_task(&third_id).is_err());
        drop(reopened);
        let uncertain = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        unix_ms.store(2_499, AtomicOrdering::SeqCst);
        assert!(open_with_test_clocks(&dir, &now, &unix_ms).is_err());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), uncertain);
        unix_ms.store(2_500, AtomicOrdering::SeqCst);
        let recovered = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        assert!(recovered.get_task(&third_id).unwrap().is_some());
        drop(recovered);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn slow_persistence_clocks_cannot_extend_task_execution_or_audit_deadlines() {
        let dir = temp_store_dir("slow-persistence-clocks");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(10_000));
        let delay_ms = Arc::new(AtomicU64::new(0));
        let return_early_sample = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let open = || {
            let monotonic = Arc::clone(&now);
            let delayed_monotonic = Arc::clone(&now);
            let unix_ms = Arc::clone(&unix_ms);
            let delay_ms = Arc::clone(&delay_ms);
            let return_early_sample = Arc::clone(&return_early_sample);
            FileFinalTaskStore::open_with_clocks(
                &dir,
                FileFinalTaskStoreConfig::default(),
                Arc::new(move || *monotonic.lock().unwrap()),
                Arc::new(final_task_timestamp),
                Arc::new(move || {
                    let delay = delay_ms.swap(0, AtomicOrdering::SeqCst);
                    let early_sample = unix_ms.fetch_add(delay, AtomicOrdering::SeqCst);
                    *delayed_monotonic.lock().unwrap() += StdDuration::from_millis(delay);
                    Ok(if return_early_sample.load(AtomicOrdering::SeqCst) {
                        early_sample
                    } else {
                        early_sample + delay
                    })
                }),
            )
            .unwrap()
        };
        let id = FinalTaskId::parse("slow-clock-work").unwrap();
        let store = open();
        let (task, notification) = make_working_task(id.as_str(), Some(10_000));
        store.create_task(task, notification).unwrap();
        let (task, _) = make_working_task("slow-clock-audit", None);
        let mut base = task.base().clone();
        base.status = FinalTaskStatus::Cancelled;
        let terminal = FinalTask::Cancelled(base);
        let audit_id = terminal.base().task_id.clone();
        store
            .create_task(terminal.clone(), final_task_notification(&terminal))
            .unwrap();
        let terminal = store.get_task_snapshot(&audit_id).unwrap().unwrap();
        let cx = Cx::for_testing();
        assert!(matches!(
            store
                .reclaim_terminal_task_if_current(
                    &cx,
                    &audit_id,
                    terminal.generation(),
                    TaskRetentionReason::OperatorRequest,
                )
                .unwrap(),
            TaskRetentionReclamation::Reclaimed(_)
        ));

        let deadlines = |store: &FileFinalTaskStore| {
            let state = store.inner.state.lock().unwrap();
            (
                state.expires_at[&id],
                state.execution_budgets[&id].total_deadline(),
                state
                    .retention_journal
                    .entries
                    .values()
                    .next()
                    .unwrap()
                    .expires_at,
            )
        };
        let original_deadlines = deadlines(&store);
        let before = store.get_task_snapshot(&id).unwrap().unwrap();
        let mut updated = before.task().clone();
        let FinalTask::Working(base) = &mut updated else {
            panic!("working task expected");
        };
        base.status_message = Some("persist with a slow clock".to_owned());
        delay_ms.store(750, AtomicOrdering::SeqCst);
        assert!(
            store
                .replace_task_if_current(
                    &before,
                    updated.clone(),
                    final_task_notification(&updated),
                )
                .unwrap()
        );
        assert_eq!(deadlines(&store), original_deadlines);
        drop(store);

        let reopened = open();
        assert_eq!(deadlines(&reopened), original_deadlines);
        drop(reopened);

        // The clock may read wall time, then be descheduled before returning.
        // Reconstructing from a monotonic sample taken after that delay would
        // grant fresh time that the wall sample did not measure.
        return_early_sample.store(true, AtomicOrdering::SeqCst);
        delay_ms.store(500, AtomicOrdering::SeqCst);
        let recovered = open();
        let recovered_deadlines = deadlines(&recovered);
        assert!(recovered_deadlines.0 <= original_deadlines.0);
        assert!(recovered_deadlines.1 <= original_deadlines.1);
        assert!(recovered_deadlines.2 <= original_deadlines.2);
        drop(recovered);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_fence_rewrite_cannot_replenish_saved_deadlines() {
        let dir = temp_store_dir("recovery-rewrite-clocks");
        let now = Arc::new(Mutex::new(Instant::now()));
        let unix_ms = Arc::new(AtomicU64::new(10_000));
        let id = FinalTaskId::parse("crashed-clock-work").unwrap();
        let (original_generation, original_retention, original_execution) = {
            let store = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
            let (task, notification) = make_working_task(id.as_str(), Some(10_000));
            let work = FinalTaskWorkDescriptor::new(json!({"job":"restart"})).unwrap();
            let snapshot = store
                .create_task_with_work(task, notification, work)
                .unwrap();
            let _claim = store
                .take_initial_work_handoff_for_owner_if_current(&snapshot, "crashed-worker")
                .unwrap()
                .unwrap();
            let state = store.inner.state.lock().unwrap();
            (
                snapshot.generation(),
                state.expires_at[&id],
                state.execution_budgets[&id].total_deadline(),
            )
        };

        let calls = Arc::new(AtomicU64::new(0));
        let clock_calls = Arc::clone(&calls);
        let monotonic = Arc::clone(&now);
        let delayed_monotonic = Arc::clone(&now);
        let delayed_wall = Arc::clone(&unix_ms);
        let recovered = FileFinalTaskStore::open_with_clocks(
            &dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(move || *monotonic.lock().unwrap()),
            Arc::new(final_task_timestamp),
            Arc::new(move || {
                // First sample computes offline time; the second prepares the
                // mandatory generation-fencing rewrite for the crashed lease.
                if clock_calls.fetch_add(1, AtomicOrdering::SeqCst) == 1 {
                    *delayed_monotonic.lock().unwrap() += StdDuration::from_millis(750);
                    delayed_wall.fetch_add(750, AtomicOrdering::SeqCst);
                }
                Ok(delayed_wall.load(AtomicOrdering::SeqCst))
            }),
        )
        .unwrap();
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
        let snapshot = recovered.get_task_snapshot(&id).unwrap().unwrap();
        assert!(snapshot.generation() > original_generation);
        drop(recovered);

        let reopened = open_with_test_clocks(&dir, &now, &unix_ms).unwrap();
        {
            let state = reopened.inner.state.lock().unwrap();
            assert_eq!(state.expires_at[&id], original_retention);
            assert_eq!(
                state.execution_budgets[&id].total_deadline(),
                original_execution
            );
            assert_eq!(state.execution_budgets[&id].attempts(), 1);
            assert_eq!(state.generations[&id], snapshot.generation());
        }
        assert!(reopened.next_initial_work_snapshot().unwrap().is_some());
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failure_before_rename_preserves_disk_and_allows_retry() {
        let dir = temp_store_dir("before-rename");
        let store = FileFinalTaskStore::open(&dir).unwrap();
        let (original, notification) = make_working_task("already-durable", Some(60_000));
        let original_id = original.base().task_id.clone();
        store.create_task(original, notification).unwrap();
        let before = store.get_task_snapshot(&original_id).unwrap().unwrap();
        let before_bytes = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let (next, notification) = make_working_task("retryable-create", Some(60_000));
        let next_id = next.base().task_id.clone();

        // The complete staging file has been synced, but no rename was attempted.
        *store.persist_fault.lock().unwrap() = Some(SnapshotCommitFault::BeforeRename);
        assert!(
            store
                .create_task(next.clone(), notification.clone())
                .is_err()
        );
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            before_bytes
        );
        assert!(store.get_task(&next_id).unwrap().is_none());
        assert_eq!(
            store
                .get_task_snapshot(&original_id)
                .unwrap()
                .unwrap()
                .generation(),
            before.generation()
        );
        assert!(!*store.tx_lock.lock().unwrap());

        store.create_task(next, notification).unwrap();
        assert!(store.get_task(&next_id).unwrap().is_some());
        drop(store);
        let reopened = FileFinalTaskStore::open(&dir).unwrap();
        assert!(reopened.get_task(&original_id).unwrap().is_some());
        assert!(reopened.get_task(&next_id).unwrap().is_some());
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_preparation_failure_rolls_back_before_any_file_write() {
        let dir = temp_store_dir("snapshot-preparation");
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let clock_failure = Arc::clone(&fail);
        let store = FileFinalTaskStore::open_with_clocks(
            &dir,
            FileFinalTaskStoreConfig::default(),
            Arc::new(Instant::now),
            Arc::new(final_task_timestamp),
            Arc::new(move || {
                if clock_failure.swap(false, AtomicOrdering::SeqCst) {
                    Err(McpError::internal_error("Injected snapshot clock failure"))
                } else {
                    system_unix_ms()
                }
            }),
        )
        .unwrap();
        let (task, notification) = make_working_task("original-record", Some(60_000));
        store.create_task(task, notification).unwrap();
        let before = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let (task, notification) = make_working_task("prepared-only", Some(60_000));
        let task_id = task.base().task_id.clone();
        fail.store(true, AtomicOrdering::SeqCst);
        assert!(
            store
                .create_task(task.clone(), notification.clone())
                .is_err()
        );
        assert!(store.get_task(&task_id).unwrap().is_none());
        assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), before);
        store.create_task(task, notification).unwrap();
        drop(store);
        let reopened = FileFinalTaskStore::open(&dir).unwrap();
        assert!(reopened.get_task(&task_id).unwrap().is_some());
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_sync_failure_quarantines_task_authority_until_reopen() {
        use std::task::{Context, Poll, Waker};

        let dir = temp_store_dir("after-rename");
        let store = FileFinalTaskStore::open(&dir).unwrap();
        let (task, notification) = make_working_task("uncertain-transition", Some(60_000));
        let task_id = task.base().task_id.clone();
        let work = FinalTaskWorkDescriptor::new(json!({"job": "must-survive"})).unwrap();
        let before = store
            .create_task_with_work(task, notification, work)
            .unwrap();
        let before_bytes = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        let mut changed = before.task().clone();
        let FinalTask::Working(base) = &mut changed else {
            panic!("working Task expected")
        };
        base.status_message = Some("replacement reached disk".to_owned());
        let notification = final_task_notification(&changed);
        *store.persist_fault.lock().unwrap() = Some(SnapshotCommitFault::AfterRename);
        let error = store
            .replace_task_if_current(&before, changed, notification)
            .unwrap_err();
        assert!(error.message.contains("uncertain"));
        let after_bytes = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        assert_ne!(
            after_bytes, before_bytes,
            "fault must occur after the actual replacement"
        );

        macro_rules! refuses_quarantine {
            ($operation:expr) => {
                assert!(
                    $operation
                        .err()
                        .expect("quarantined operation must fail")
                        .message
                        .contains("uncertain"),
                    "Task authority escaped quarantine",
                )
            };
        }
        // Metadata, payloads, worker authority and recovery all share the guard.
        refuses_quarantine!(store.get_task_access_metadata(&task_id));
        refuses_quarantine!(store.get_task(&task_id));
        refuses_quarantine!(store.get_task_snapshot(&task_id));
        refuses_quarantine!(store.work_descriptor_if_current(&before));
        refuses_quarantine!(store.task_execution_budget_if_current(&before));
        refuses_quarantine!(
            store.task_retention_deadline_if_current(&task_id, before.generation())
        );
        refuses_quarantine!(store.is_cancellation_requested(&task_id));
        refuses_quarantine!(store.next_initial_work_snapshot());
        refuses_quarantine!(store.next_initial_work_snapshot_after(None));
        refuses_quarantine!(store.next_accepted_input_snapshot());
        refuses_quarantine!(store.next_accepted_input_snapshot_after(None));
        refuses_quarantine!(store.next_expired_execution_snapshot());
        refuses_quarantine!(
            store.take_initial_work_handoff_for_owner_if_current(&before, "runner")
        );
        refuses_quarantine!(store.take_input_handoff_for_owner_if_current(&before, "runner"));
        refuses_quarantine!(store.renew_handoff_dispatch_if_current(
            &task_id,
            before.generation(),
            "runner",
            1
        ));
        refuses_quarantine!(store.request_cancellation(&task_id));
        refuses_quarantine!(store.persisted_original_operation_tool_name(&task_id));
        refuses_quarantine!(store.reauthorization_page(None, 1));
        refuses_quarantine!(store.recover_from_disk());
        assert!(store.latest_notification(&task_id).is_none());

        let caller = fastmcp_core::McpContext::new(Cx::for_testing(), 1);
        let mut read = store.get_task_snapshot_with_context(&caller, &task_id);
        match std::future::Future::poll(read.as_mut(), &mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => refuses_quarantine!(result),
            Poll::Pending => panic!("quarantined asynchronous read must not wait"),
        }
        drop(read);
        let (other, other_notification) = make_working_task("must-not-overwrite", Some(60_000));
        refuses_quarantine!(store.create_task(other, other_notification));
        assert_eq!(
            std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(),
            after_bytes
        );
        assert!(
            FileFinalTaskStore::open(&dir).is_err(),
            "quarantine retains the exclusive store lock"
        );

        // Informational aggregate getters do not perform recovery or clear quarantine.
        assert_eq!(store.task_count(), 1);
        assert!(store.retained_payload_bytes() > 0);
        refuses_quarantine!(store.get_task(&task_id));
        drop(store);

        let reopened = FileFinalTaskStore::open(&dir).unwrap();
        let current = reopened.get_task_snapshot(&task_id).unwrap().unwrap();
        assert_eq!(
            current.task().base().status_message.as_deref(),
            Some("replacement reached disk")
        );
        assert!(current.generation() > before.generation());
        assert_eq!(current.creation_generation(), before.creation_generation());
        assert!(reopened.next_initial_work_snapshot().unwrap().is_some());
        assert!(
            !reopened
                .replace_task_if_current(
                    &before,
                    before.task().clone(),
                    final_task_notification(before.task()),
                )
                .unwrap(),
            "an obsolete pre-failure generation must remain fenced out"
        );
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn planted_negatives_lock_conflict_tamper_corruption_and_persist_rollback() {
        let dir = temp_store_dir("planted-negatives");
        let id1 = FinalTaskId::parse("good-1").unwrap();
        let id2 = FinalTaskId::parse("rolled-back-2").unwrap();

        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            // 1. Concurrent second open on same directory MUST fail closed (exclusive lock).
            let conflict = FileFinalTaskStore::open(&dir);
            assert!(
                conflict.is_err(),
                "second active FileFinalTaskStore on the same directory must fail closed"
            );

            let (t1, n1) = make_working_task("good-1", Some(60_000));
            store.create_task(t1, n1).unwrap();
            let snap1_before = store.get_task_snapshot(&id1).unwrap().unwrap();

            // 2. Inject a persist failure on second create -> must fail AND leave state untouched!
            store.set_fail_next_persist(true);
            let (t2, n2) = make_working_task("rolled-back-2", Some(60_000));
            assert!(store.create_task(t2, n2).is_err());
            assert!(
                store.get_task(&id2).unwrap().is_none(),
                "failed durable commit must roll back live memory completely"
            );
            assert_eq!(store.task_count(), 1);
            assert_eq!(
                store.get_task_snapshot(&id1).unwrap().unwrap().generation(),
                snap1_before.generation()
            );
        }

        // Verify disk matches rolled-back state cleanly before tampering.
        {
            let clean = FileFinalTaskStore::open(&dir).unwrap();
            assert_eq!(clean.task_count(), 1);
            assert!(clean.get_task(&id1).unwrap().is_some());
            assert!(clean.get_task(&id2).unwrap().is_none());
        }

        // 3. Single-byte tamper in payload_json MUST fail SHA-256 verification on reopen!
        let state_path = dir.join(STATE_FILE_NAME);
        let original_bytes = std::fs::read(&state_path).unwrap();
        let mut tampered: serde_json::Value = serde_json::from_slice(&original_bytes).unwrap();
        let payload = tampered["payload_json"].as_str().unwrap().to_owned();
        tampered["payload_json"] = json!(payload.replacen("queued", "pwned!", 1));
        std::fs::write(&state_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(
            FileFinalTaskStore::open(&dir).is_err(),
            "single-field tamper must fail SHA-256 envelope verification"
        );

        // 4. Unsupported format_version MUST fail closed!
        let mut bad_ver: serde_json::Value = serde_json::from_slice(&original_bytes).unwrap();
        bad_ver["format_version"] = json!(99);
        std::fs::write(&state_path, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        assert!(FileFinalTaskStore::open(&dir).is_err());

        // 5. Truncated / garbage state file MUST fail closed!
        std::fs::write(&state_path, b"{\"magic\":\"FASTMCP_FINAL_TASKS_V1\"").unwrap();
        assert!(FileFinalTaskStore::open(&dir).is_err());

        // 6. Regular file path (not a directory) MUST fail closed!
        assert!(FileFinalTaskStore::open(&state_path).is_err());

        // 7. Restore original bytes, verify FinalTaskRuntime::open_file_store + ServerBuilder wiring.
        std::fs::write(&state_path, &original_bytes).unwrap();
        let (runtime, runtime_store) = FinalTaskRuntime::open_file_store(
            &dir,
            FileFinalTaskStoreConfig::default(),
            FinalTaskRuntimeConfig::new(60_000, Some(50)).unwrap(),
            Arc::new(|_| {}),
        )
        .unwrap();
        assert_eq!(runtime_store.task_count(), 1);
        assert!(runtime.get_task(&id1).is_ok());
        let _server = crate::ServerBuilder::new("file-store-server", "1.0.0")
            .final_tasks(runtime)
            .expect("ServerBuilder::final_tasks accepts file-backed FinalTaskRuntime")
            .build();
        drop(runtime_store);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn regular_state_and_lock_files_reopen_with_exclusive_ownership() {
        let dir = temp_store_dir("regular-file-admission");
        let id = FinalTaskId::parse("regular-file-task").unwrap();
        let generation = {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let (task, notification) = make_working_task(id.as_str(), None);
            store.create_task(task, notification).unwrap();
            assert!(FileFinalTaskStore::open(&dir).is_err());
            store.get_task_snapshot(&id).unwrap().unwrap().generation()
        };
        let committed = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
        {
            let cap_dir = Dir::open_ambient_dir(&dir, ambient_authority()).unwrap();
            let reopened =
                FileFinalTaskStore::open_in_dir(cap_dir, FileFinalTaskStoreConfig::default())
                    .unwrap();
            assert_eq!(reopened.task_count(), 1);
            assert_eq!(
                reopened
                    .get_task_snapshot(&id)
                    .unwrap()
                    .unwrap()
                    .generation(),
                generation
            );
            assert!(FileFinalTaskStore::open(&dir).is_err());
            assert_eq!(std::fs::read(dir.join(STATE_FILE_NAME)).unwrap(), committed);
        }
        let reopened = FileFinalTaskStore::open(&dir).unwrap();
        assert!(reopened.get_task(&id).unwrap().is_some());
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn state_and_lock_symlinks_are_refused_before_recovery() {
        for file_name in [STATE_FILE_NAME, LOCK_FILE_NAME] {
            for dangling in [false, true] {
                let dir = temp_store_dir("symlink-file-admission");
                {
                    let store = FileFinalTaskStore::open(&dir).unwrap();
                    let (task, notification) = make_working_task("symlink-task", None);
                    store.create_task(task, notification).unwrap();
                }
                let state_before = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
                let saved_name = format!("saved-{file_name}");
                let saved_path = dir.join(&saved_name);
                std::fs::rename(dir.join(file_name), &saved_path).unwrap();
                let target_before = std::fs::read(&saved_path).unwrap();
                let target = if dangling {
                    "absent-target"
                } else {
                    &saved_name
                };
                std::os::unix::fs::symlink(target, dir.join(file_name)).unwrap();
                let orphan = dir.join(format!("{STATE_TMP_PREFIX}99999.keep"));
                std::fs::write(&orphan, b"retain-on-refusal").unwrap();

                assert!(
                    FileFinalTaskStore::open(&dir).is_err(),
                    "{file_name} must not follow a symlink, including an in-directory target"
                );
                assert_eq!(
                    std::fs::read_link(dir.join(file_name)).unwrap(),
                    Path::new(target)
                );
                assert_eq!(std::fs::read(&saved_path).unwrap(), target_before);
                let state_path = if file_name == STATE_FILE_NAME {
                    saved_path
                } else {
                    dir.join(STATE_FILE_NAME)
                };
                assert_eq!(std::fs::read(state_path).unwrap(), state_before);
                assert_eq!(std::fs::read(&orphan).unwrap(), b"retain-on-refusal");
                assert!(!dir.join("absent-target").exists());
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn state_and_lock_fifos_are_refused_without_waiting_for_a_peer() {
        use std::os::unix::fs::FileTypeExt as _;
        use std::process::{Command, Stdio};

        const CHILD_DIR: &str = "FASTMCP_FILE_TASK_STORE_FIFO_PROBE_DIR";
        const CHILD_TEST: &str =
            "tasks::file_store::tests::state_and_lock_fifos_are_refused_without_waiting_for_a_peer";
        const COMPLETED_MARKER: &str = "fifo-refusal-completed";

        // Run the potentially blocking open in a subprocess so removing the
        // nonblocking flag produces a bounded test failure, not a hung suite.
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let dir = std::path::PathBuf::from(dir);
            assert!(FileFinalTaskStore::open(&dir).is_err());
            std::fs::write(dir.join(COMPLETED_MARKER), b"refused").unwrap();
            return;
        }

        for file_name in [STATE_FILE_NAME, LOCK_FILE_NAME] {
            let dir = temp_store_dir("fifo-file-admission");
            {
                let store = FileFinalTaskStore::open(&dir).unwrap();
                let (task, notification) = make_working_task("fifo-task", None);
                store.create_task(task, notification).unwrap();
            }
            let state_before = std::fs::read(dir.join(STATE_FILE_NAME)).unwrap();
            let saved_path = dir.join(format!("saved-{file_name}"));
            std::fs::rename(dir.join(file_name), &saved_path).unwrap();
            let target_before = std::fs::read(&saved_path).unwrap();
            assert!(
                Command::new("mkfifo")
                    .arg(dir.join(file_name))
                    .status()
                    .expect("Unix FIFO regression requires mkfifo")
                    .success()
            );
            let orphan = dir.join(format!("{STATE_TMP_PREFIX}99999.keep"));
            std::fs::write(&orphan, b"retain-on-refusal").unwrap();

            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", CHILD_TEST, "--nocapture"])
                .env(CHILD_DIR, &dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + StdDuration::from_secs(5);
            let mut timed_out = false;
            let mut wait_failed = false;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {}
                    Err(_) => {
                        wait_failed = true;
                        let _ = child.kill();
                        break;
                    }
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(StdDuration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                !timed_out && !wait_failed && output.status.success(),
                "{file_name} refusal must finish without a FIFO peer: timed_out={timed_out}, \
                 wait_failed={wait_failed}, stdout={}, stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            // The marker proves the selected test ran; a zero-test child
            // process exiting successfully is not evidence of refusal.
            assert_eq!(
                std::fs::read(dir.join(COMPLETED_MARKER)).unwrap(),
                b"refused"
            );
            assert!(
                std::fs::symlink_metadata(dir.join(file_name))
                    .unwrap()
                    .file_type()
                    .is_fifo()
            );
            assert_eq!(std::fs::read(&saved_path).unwrap(), target_before);
            let state_path = if file_name == STATE_FILE_NAME {
                saved_path
            } else {
                dir.join(STATE_FILE_NAME)
            };
            assert_eq!(std::fs::read(state_path).unwrap(), state_before);
            assert_eq!(std::fs::read(&orphan).unwrap(), b"retain-on-refusal");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn planted_negatives_tighter_quota_symlink_root_and_impossible_terminal_lease() {
        let dir = temp_store_dir("quota-symlink-terminal");

        {
            let store = FileFinalTaskStore::open(&dir).unwrap();
            let (t1, n1) = make_working_task("quota-task-1", Some(60_000));
            let (t2, n2) = make_working_task("quota-task-2", Some(60_000));
            store.create_task(t1, n1).unwrap();
            store.create_task(t2, n2).unwrap();
        }

        // Tighter max_tasks quota than persisted task count MUST fail closed.
        let tight = FileFinalTaskStoreConfig {
            max_tasks: 1,
            ..FileFinalTaskStoreConfig::default()
        };
        assert!(
            FileFinalTaskStore::open_with_config(&dir, tight).is_err(),
            "reopening with max_tasks smaller than retained tasks must fail closed"
        );

        // Symlink store root MUST fail closed on Unix.
        #[cfg(unix)]
        {
            let symlink_path = dir.with_file_name(format!(
                "{}-symlink",
                dir.file_name().unwrap().to_string_lossy()
            ));
            std::os::unix::fs::symlink(&dir, &symlink_path).unwrap();
            assert!(
                FileFinalTaskStore::open(&symlink_path).is_err(),
                "symbolic-link store directory root must fail closed"
            );
            let _ = std::fs::remove_file(&symlink_path);
        }

        // Terminal task with active lease/work state in a validly-hashed snapshot MUST fail closed.
        let terminal_dir = temp_store_dir("terminal-impossible-state");
        {
            let store = FileFinalTaskStore::open(&terminal_dir).unwrap();
            let (base_task, _) = make_working_task("term-task", None);
            let mut base = base_task.base().clone();
            base.status = FinalTaskStatus::Cancelled;
            let terminal = FinalTask::Cancelled(base);
            store
                .create_task(terminal.clone(), final_task_notification(&terminal))
                .unwrap();
        }
        let state_path = terminal_dir.join(STATE_FILE_NAME);
        let mut envelope: DurableStoreEnvelopeV1 =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        let mut persisted: DurableStoreStateV1 =
            serde_json::from_str(&envelope.payload_json).unwrap();
        persisted.tasks[0].had_active_lease = true;
        let payload_json = serde_json::to_string(&persisted).unwrap();
        let digest = sha256_bounded(payload_json.as_bytes(), HARD_MAX_STATE_FILE_BYTES).unwrap();
        envelope.payload_sha256_hex = encode_hex_lower(digest.as_bytes());
        envelope.payload_json = payload_json;
        std::fs::write(&state_path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(
            FileFinalTaskStore::open(&terminal_dir).is_err(),
            "terminal task with had_active_lease must fail closed even with a valid checksum"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&terminal_dir);
    }

    #[test]
    fn open_in_dir_persists_recovers_and_cleans_stale_tmp_orphans_fail_closed() {
        let dir_path = temp_store_dir("open-in-dir-and-stale-tmp");
        std::fs::create_dir_all(&dir_path).unwrap();

        let created_id = {
            let cap_dir = Dir::open_ambient_dir(&dir_path, ambient_authority()).unwrap();
            let store =
                FileFinalTaskStore::open_in_dir(cap_dir, FileFinalTaskStoreConfig::default())
                    .unwrap();
            assert_eq!(store.recovered_stale_tmp_files_cleaned(), 0);
            let (task, notification) = make_working_task("cap-dir-task", Some(60_000));
            let id = task.base().task_id.clone();
            store.create_task(task, notification).unwrap();
            assert_eq!(store.task_count(), 1);
            id
        };

        // Simulate crashes between tmp-write and rename leaving stale staging files.
        let orphan_a = dir_path.join(format!("{STATE_TMP_PREFIX}99999.0"));
        let orphan_b = dir_path.join(format!("{STATE_TMP_PREFIX}99999.1"));
        std::fs::write(&orphan_a, b"partial-write-orphan-a").unwrap();
        std::fs::write(&orphan_b, b"partial-write-orphan-b").unwrap();

        let state_before = std::fs::read(dir_path.join(STATE_FILE_NAME)).unwrap();
        {
            let cap_dir = Dir::open_ambient_dir(&dir_path, ambient_authority()).unwrap();
            let recovered =
                FileFinalTaskStore::open_in_dir(cap_dir, FileFinalTaskStoreConfig::default())
                    .unwrap();
            assert_eq!(
                recovered.recovered_stale_tmp_files_cleaned(),
                2,
                "both regular stale tmp orphans must be cleaned during recovery"
            );
            assert!(!orphan_a.exists(), "orphan_a must be unlinked");
            assert!(!orphan_b.exists(), "orphan_b must be unlinked");
            assert_eq!(recovered.task_count(), 1);
            let snap = recovered.get_task_snapshot(&created_id).unwrap().unwrap();
            assert_eq!(snap.task().base().task_id, created_id);
        }

        // Planted negative (RH-5): a symlink disguised as a staging tmp file MUST
        // fail closed without deleting the symlink target or altering committed state.
        #[cfg(unix)]
        {
            let sentinel_target = dir_path.join("sentinel-do-not-delete.txt");
            std::fs::write(&sentinel_target, b"untouched").unwrap();
            let symlink_tmp = dir_path.join(format!("{STATE_TMP_PREFIX}99999.symlink"));
            std::os::unix::fs::symlink(&sentinel_target, &symlink_tmp).unwrap();

            let cap_dir = Dir::open_ambient_dir(&dir_path, ambient_authority()).unwrap();
            assert!(
                FileFinalTaskStore::open_in_dir(cap_dir, FileFinalTaskStoreConfig::default())
                    .is_err(),
                "symlink staging path must fail closed during recovery"
            );
            assert_eq!(
                std::fs::read(&sentinel_target).unwrap(),
                b"untouched",
                "fail-closed recovery must never touch the symlink target"
            );
            assert_eq!(
                std::fs::read(dir_path.join(STATE_FILE_NAME)).unwrap(),
                state_before,
                "fail-closed recovery must leave committed state.v1.json byte-identical"
            );
            let _ = std::fs::remove_file(&symlink_tmp);
            let _ = std::fs::remove_file(&sentinel_target);
        }

        // Planted negative (RH-5): a tampered state.v1.json MUST fail closed
        // BEFORE unlinking any stale tmp staging files (zero disk mutation).
        {
            let tamper_orphan = dir_path.join(format!("{STATE_TMP_PREFIX}99999.keep"));
            std::fs::write(&tamper_orphan, b"untouched-orphan").unwrap();
            let mut tampered = state_before.clone();
            if let Some(last) = tampered.last_mut() {
                *last ^= 0xff;
            }
            std::fs::write(dir_path.join(STATE_FILE_NAME), &tampered).unwrap();

            let cap_dir = Dir::open_ambient_dir(&dir_path, ambient_authority()).unwrap();
            assert!(
                FileFinalTaskStore::open_in_dir(cap_dir, FileFinalTaskStoreConfig::default())
                    .is_err(),
                "tampered state.v1.json must fail closed"
            );
            assert_eq!(
                std::fs::read(&tamper_orphan).unwrap(),
                b"untouched-orphan",
                "failed state recovery must not unlink stale tmp files on disk"
            );
            assert_eq!(
                std::fs::read(dir_path.join(STATE_FILE_NAME)).unwrap(),
                tampered,
                "failed state recovery must leave tampered state file untouched"
            );
        }

        let _ = std::fs::remove_dir_all(&dir_path);
    }
}
