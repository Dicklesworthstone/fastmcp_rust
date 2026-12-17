//! Renderer-independent operational observations and server statistics.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

mod prometheus;

pub use prometheus::{
    MAX_OPERATOR_PROMETHEUS_BYTES, OPERATOR_PROMETHEUS_CONTENT_TYPE,
    OPERATOR_PROMETHEUS_SCHEMA_VERSION, OperatorMetricsError,
};

/// Frozen protocol policy for one observed endpoint generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorProfile {
    /// Only MCP 2026-07-28 is admitted.
    Modern,
    /// Only MCP 2024-11-05 is admitted.
    Legacy2024,
    /// The endpoint negotiates between the supported protocol eras.
    Auto,
}

/// Lifecycle of the specific contributor named by a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorLifecycle {
    /// Bound or configured, but its serving future has not entered service.
    Starting,
    /// The serving future has completed startup and can admit work.
    Running,
    /// New admission is fenced while already admitted work drains.
    Stopping,
    /// The contributor no longer admits work; retained children may still settle.
    Stopped,
}

/// Structural readiness, independent of time-varying last-slot availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorReadiness {
    /// The serving future has not completed startup.
    Starting,
    /// The contributor is structurally capable of admitting work.
    Ready,
    /// A structural precondition prevents admission.
    NotReady,
    /// Shutdown has fenced admission.
    Stopping,
}

/// Closed, identity-free reason vocabulary for core operational observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorReason {
    /// The listener has not entered its serving loop.
    StartupPending,
    /// The configured connection capacity is zero.
    ConnectionCapacityDisabled,
    /// All configured connection slots are currently charged.
    ConnectionCapacitySaturated,
    /// The listener is draining admitted work.
    ListenerStopping,
    /// The listener lifetime has ended.
    ListenerStopped,
    /// The configured request capacity is zero.
    RequestCapacityDisabled,
    /// All configured request slots are currently charged.
    RequestCapacitySaturated,
    /// The configured response correlation capacity is zero.
    CorrelationCapacityDisabled,
    /// All configured response correlation slots are currently charged.
    CorrelationCapacitySaturated,
    /// The executor cannot allocate another request generation.
    ExecutorGenerationExhausted,
    /// A terminal connection or cleanup failure fenced execution.
    ExecutorFailed,
    /// The executor has intentionally stopped admitting work; cleanup may still settle.
    ExecutorStopped,
    /// At least one configured output retention limit is zero.
    OutputCapacityDisabled,
    /// Every configured output frame slot is currently charged.
    OutputFrameCapacitySaturated,
    /// The output byte budget is fully retained.
    OutputByteCapacitySaturated,
    /// The connection has stopped ingress while accepted output drains.
    OutputStopping,
    /// The output contributor has stopped; it cannot admit another frame.
    OutputStopped,
    /// A serving or output failure has made this output contributor unavailable.
    OutputFailed,
    /// A deployment or owner bound on retained Tasks or charged bytes is exhausted.
    TaskStorageCapacitySaturated,
    /// A shared or individual-owner application execution limit is exhausted.
    TaskExecutionCapacitySaturated,
    /// The separate terminal-reclamation journal cannot retain another receipt.
    TaskRetentionCapacitySaturated,
}

/// Fixed-size connection gauges from the same admission critical section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorConnectionCapacity {
    /// Immutable maximum number of charged connection slots.
    pub limit: usize,
    /// Slots retained by accepted connection work.
    pub active: usize,
    /// Slots held by unconsumed admission probes, including queued handoffs.
    pub reserved: usize,
}

impl OperatorConnectionCapacity {
    /// Currently charged slots; snapshots never promise future availability.
    #[must_use]
    pub const fn in_use(self) -> usize {
        self.active.saturating_add(self.reserved)
    }

    /// Whether every configured slot is currently charged.
    #[must_use]
    pub const fn is_saturated(self) -> bool {
        self.in_use() >= self.limit
    }
}

/// Fixed-cardinality, saturating counters for one listener generation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperatorConnectionCounters {
    /// Native connections admitted, including transferred probe reservations.
    pub accepted: u64,
    /// Native connections refused by connection admission.
    pub rejected: u64,
    /// Probe reservations successfully acquired.
    pub probes_acquired: u64,
    /// Charged slots released by connection completion or reservation settlement.
    pub released: u64,
    /// Unconsumed reservations reclaimed after their monotonic deadline.
    pub expired: u64,
    /// Unconsumed reservations reclaimed after caller cancellation.
    pub cancelled: u64,
    /// Unconsumed reservations revoked by listener shutdown.
    pub shutdown_revoked: u64,
    /// At least one counter reached its representable ceiling.
    pub overflowed: bool,
}

/// Typed HTTP connection contributor; never used for executor request counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorHttpConnections {
    /// Connection slots charged by native admission and live probes.
    pub connections: OperatorConnectionCapacity,
    /// Fixed counters for this listener generation.
    pub counters: OperatorConnectionCounters,
}

/// Retained NDJSON output, including the frame currently owned by the writer.
///
/// Byte charges include each frame's newline. These observations describe
/// retention, not kernel socket buffers or a promise that another frame fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorOutputCapacity {
    /// Maximum number of retained frames.
    pub frame_limit: usize,
    /// Maximum retained encoded bytes.
    pub byte_limit: usize,
    /// Queued frames plus the frame being written.
    pub retained_frames: usize,
    /// Encoded bytes charged to those frames.
    pub retained_bytes: usize,
}

impl OperatorOutputCapacity {
    /// Whether all frame slots are currently charged.
    #[must_use]
    pub const fn frames_saturated(self) -> bool {
        self.retained_frames >= self.frame_limit
    }

    /// Whether the encoded byte budget is fully charged.
    #[must_use]
    pub const fn bytes_saturated(self) -> bool {
        self.retained_bytes >= self.byte_limit
    }
}

/// Fixed, saturating counters for one stdio output generation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperatorOutputCounters {
    /// Frames admitted to the actual output queue.
    pub enqueued: u64,
    /// Frames refused by the encoded frame, frame-count, or byte bound.
    pub rejected_capacity: u64,
    /// Frame charges released after writing, suppression, or teardown.
    /// This is not a peer-delivery acknowledgement.
    pub released: u64,
    /// Failed frame writes or writer closes.
    pub writer_failures: u64,
    /// At least one increment exceeded the representable counter range.
    pub overflowed: bool,
}

/// Privacy-safe observations of the caller-owned stdio writer and outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorStdioOutput {
    /// Capacity copied from the live output admission cell.
    pub capacity: OperatorOutputCapacity,
    /// Counters from that same cell and generation.
    pub counters: OperatorOutputCounters,
    /// Serving has encountered a terminal error; no peer error text is retained.
    pub failed: bool,
}

/// Counts of the five official Task states, without identifiers or payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorTaskStates {
    /// Retained records in the `working` state, including queued work.
    pub working: usize,
    /// Retained records waiting for peer input.
    pub input_required: usize,
    /// Completed results still held by retention policy.
    pub completed: usize,
    /// Failed results still held by retention policy.
    pub failed: usize,
    /// Cancelled records still held by retention policy.
    pub cancelled: usize,
}

/// Retained Task storage, including capacity reserved for mandatory retirement.
///
/// Terminal results remain charged until ordinary expiry or authorized reclamation.
/// Owner observations are aggregate counts; no principal or Task identity is exposed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorTaskStorage {
    /// Deployment-wide retained-record ceiling.
    pub task_limit: usize,
    /// Actual retained records, including terminal and not-yet-reclaimed records.
    pub retained_tasks: usize,
    /// Deployment-wide compact-JSON byte ceiling, including reservations.
    pub byte_limit: usize,
    /// Charged encoded payload bytes, excluding unused terminal reservations.
    pub retained_bytes: usize,
    /// Charged headroom for mandatory cancellation or execution-limit retirement.
    pub reserved_terminal_bytes: usize,
    /// Retained-record ceiling for each immutable principal partition.
    pub owner_task_limit: usize,
    /// Encoded-byte ceiling for each partition, including reservations.
    pub owner_byte_limit: usize,
    /// Partitions with retained records; unbound embedding tasks share one.
    pub owner_partitions: usize,
    /// Partitions at either their count or charged-byte ceiling.
    pub saturated_owner_partitions: usize,
}

impl OperatorTaskStorage {
    /// Includes reservation bytes unavailable to new or expanding Tasks.
    #[must_use]
    pub const fn charged_bytes(self) -> usize {
        self.retained_bytes
            .saturating_add(self.reserved_terminal_bytes)
    }

    /// Deployment-wide storage pressure; individual owner pressure is separate.
    #[must_use]
    pub const fn is_saturated(self) -> bool {
        self.retained_tasks >= self.task_limit || self.charged_bytes() >= self.byte_limit
    }

    /// Whether charged bytes exceed the representable gauge range.
    #[must_use]
    pub const fn overflowed(self) -> bool {
        self.retained_bytes
            .checked_add(self.reserved_terminal_bytes)
            .is_none()
    }
}

/// Shared Task execution reservations, including claims and post-result cleanup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorTaskExecution {
    /// Deployment-wide bound on outstanding execution reservations.
    pub limit: usize,
    /// Claims and live application futures that still own a slot.
    pub reserved: usize,
    /// Execution ceiling for each immutable principal partition.
    pub owner_limit: usize,
    /// Partitions with outstanding execution reservations.
    pub owner_partitions: usize,
    /// Partitions at their execution ceiling.
    pub saturated_owner_partitions: usize,
}

impl OperatorTaskExecution {
    /// Whether all deployment-wide execution slots are charged.
    #[must_use]
    pub const fn is_saturated(self) -> bool {
        self.reserved >= self.limit
    }
}

/// Capacity of the separate bounded terminal-reclamation audit journal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorTaskRetention {
    /// Maximum retained reclamation receipts.
    pub record_limit: usize,
    /// Receipts physically retained until journal maintenance releases them.
    pub retained_records: usize,
    /// Separate encoded-byte ceiling for the audit/idempotency journal.
    pub byte_limit: usize,
    /// Bytes charged to retained receipts.
    pub retained_bytes: usize,
}

impl OperatorTaskRetention {
    /// Whether the journal has exhausted either declared capacity bound.
    #[must_use]
    pub const fn is_saturated(self) -> bool {
        self.retained_records >= self.record_limit || self.retained_bytes >= self.byte_limit
    }
}

/// One coherent, fixed-size observation of a Task store and its execution pool.
///
/// This contributor describes storage and execution reservations, not whether a
/// Task service is running or a persistent backend has been qualified. Expired
/// records remain visible until normal store maintenance actually releases them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorTaskStore {
    /// Official Task-state counts from the same store boundary.
    pub states: OperatorTaskStates,
    /// Retained payload and terminal-reservation charges.
    pub storage: OperatorTaskStorage,
    /// Shared execution reservations, including asynchronous cleanup.
    pub execution: OperatorTaskExecution,
    /// Separate administrative receipt retention.
    pub retention: OperatorTaskRetention,
}

/// Request slots charged by the client executor's own admission primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorRequestCapacity {
    /// Immutable maximum number of charged request slots.
    pub limit: usize,
    /// Requests awaiting their elected terminal outcome.
    pub pending: usize,
    /// Cancellation and rejection controls still awaiting a transport commit.
    pub deferred_controls: usize,
}

impl OperatorRequestCapacity {
    /// Currently charged slots, including controls retained after owner release.
    #[must_use]
    pub const fn in_use(self) -> usize {
        self.pending.saturating_add(self.deferred_controls)
    }

    /// Whether every configured request slot is currently charged.
    #[must_use]
    pub const fn is_saturated(self) -> bool {
        self.in_use() >= self.limit
    }

    /// Whether the sum exceeds the representable gauge range.
    #[must_use]
    pub const fn overflowed(self) -> bool {
        self.pending.checked_add(self.deferred_controls).is_none()
    }
}

/// Correlation charges retained by the client executor.
///
/// An unconsumed final result can retain both a terminal receipt and a
/// tombstone. They are separate charges in the executor's admission budget,
/// so this is a resource count, not a count of distinct request IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorCorrelationCapacity {
    /// Immutable maximum number of charged correlation slots.
    pub limit: usize,
    /// Correlations retained by requests awaiting their terminal outcome.
    pub pending: usize,
    /// Retired response correlations retained against late peer frames.
    pub tombstones: usize,
    /// Unconsumed outcomes or terminal receipts, charged once per retained pair.
    pub retained_terminals: usize,
}

impl OperatorCorrelationCapacity {
    /// Currently retained charges, using the executor's admission arithmetic.
    #[must_use]
    pub const fn in_use(self) -> usize {
        self.pending
            .saturating_add(self.tombstones)
            .saturating_add(self.retained_terminals)
    }

    /// Whether every configured correlation slot is currently charged.
    #[must_use]
    pub const fn is_saturated(self) -> bool {
        self.in_use() >= self.limit
    }

    /// Whether the sum exceeds the representable gauge range.
    #[must_use]
    pub const fn overflowed(self) -> bool {
        match self.pending.checked_add(self.tombstones) {
            Some(charged) => charged.checked_add(self.retained_terminals).is_none(),
            None => true,
        }
    }
}

/// Typed client contributor containing only bounded admission gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorExecutorCapacity {
    /// In-flight requests and deferred transport controls.
    pub requests: OperatorRequestCapacity,
    /// Pending and retired response-correlation charges.
    pub correlations: OperatorCorrelationCapacity,
}

/// Executor admission state copied from the same cell as its capacity gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorExecutorState {
    /// The selected transport era is installed and new execution is possible.
    Running,
    /// The immutable connection has used every request generation.
    GenerationExhausted,
    /// A terminal connection or cleanup failure prevents new execution.
    Failed,
    /// The owner has stopped execution; transport cleanup may still settle.
    Stopped,
}

/// Snapshot collection could not immediately copy its bounded contributor state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorSnapshotError {
    /// Admission currently owns the contributor cell; retry a later observation.
    Busy,
    /// No unique configuration generation could be allocated for this contributor.
    /// Protocol execution is independent of observation generation allocation.
    GenerationExhausted,
    /// A panic poisoned the contributor cell; no coherent snapshot is available.
    Poisoned,
    /// The contributor was dropped or belongs to another process generation.
    Unavailable,
}

impl std::fmt::Display for OperatorSnapshotError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Busy => "operator snapshot contributor is busy",
            Self::GenerationExhausted => "operator snapshot configuration generation exhausted",
            Self::Poisoned => "operator snapshot contributor state is poisoned",
            Self::Unavailable => "operator snapshot contributor is unavailable",
        })
    }
}

impl std::error::Error for OperatorSnapshotError {}

/// Exporter-neutral source of bounded, typed operational observations.
///
/// Capturing a snapshot never reserves admission or invokes protocol dispatch.
/// Exporters consume the returned value after all contributor locks are released.
pub trait OperatorSnapshotSource<Contributor = OperatorHttpConnections> {
    /// Attempts a non-waiting capture of the contributor's current generation.
    fn operator_snapshot(&self) -> Result<OperatorSnapshot<Contributor>, OperatorSnapshotError>;
}

/// Immutable, privacy-safe observation of one typed contributor generation.
///
/// Schema 3 distinguishes HTTP connection admission, client request/correlation
/// admission, and retained stdio output. The default contributor preserves the
/// HTTP listener API; [`OperatorExecutorSnapshot`] and [`OperatorStdioSnapshot`]
/// name the client and stdio observations explicitly. [`OperatorTaskSnapshot`]
/// uses schema version 4 for the separate Task-store contributor; existing
/// listener, executor, and stdio contributors retain schema version 3.
/// No contributor asserts process-wide progress, credential availability,
/// durable task readiness, or per-request byte budgets.
/// In particular, `Ready` may coincide with saturation: only an acquired live
/// admission permit reserves capacity. No address, peer identity, error text,
/// request data, wall-clock time, or dynamic label appears in this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorSnapshot<Contributor = OperatorHttpConnections> {
    schema_version: u32,
    captured_at: Instant,
    configuration_generation: u64,
    profile: OperatorProfile,
    lifecycle: OperatorLifecycle,
    readiness: OperatorReadiness,
    reasons: [Option<OperatorReason>; 3],
    contributor: Contributor,
}

/// Explicit client snapshot type for storage, trait objects, and exporter APIs.
pub type OperatorExecutorSnapshot = OperatorSnapshot<OperatorExecutorCapacity>;

/// Explicit stdio writer snapshot type for storage and exporter APIs.
pub type OperatorStdioSnapshot = OperatorSnapshot<OperatorStdioOutput>;

/// Explicit Task-store snapshot type, distinct from listener readiness.
pub type OperatorTaskSnapshot = OperatorSnapshot<OperatorTaskStore>;

impl<Contributor> OperatorSnapshot<Contributor> {
    /// Captures through a shipped contributor without acquiring an admission slot.
    /// The contributor type is inferred from `source`.
    pub fn capture(
        source: &(impl OperatorSnapshotSource<Contributor> + ?Sized),
    ) -> Result<Self, OperatorSnapshotError> {
        source.operator_snapshot()
    }

    /// Version of the bounded, typed contributor observation schema.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Monotonic capture instant; not a wall-clock timestamp or portable identity.
    #[must_use]
    pub const fn captured_at(&self) -> Instant {
        self.captured_at
    }

    /// Opaque process-local configuration identity, scoped to its contributor kind.
    #[must_use]
    pub const fn configuration_generation(&self) -> u64 {
        self.configuration_generation
    }

    /// Frozen protocol policy of the observed contributor.
    #[must_use]
    pub const fn profile(&self) -> OperatorProfile {
        self.profile
    }

    /// Contributor lifecycle at capture.
    #[must_use]
    pub const fn lifecycle(&self) -> OperatorLifecycle {
        self.lifecycle
    }

    /// Structural admission readiness, independent of saturation.
    #[must_use]
    pub const fn readiness(&self) -> OperatorReadiness {
        self.readiness
    }

    /// Typed contributor data from the same configuration and capture instant.
    #[must_use]
    pub const fn contributor(&self) -> &Contributor {
        &self.contributor
    }
}

impl OperatorSnapshot<OperatorHttpConnections> {
    /// Version of the bounded, typed contributor observation schema.
    pub const SCHEMA_VERSION: u32 = 3;

    /// Constructs a bounded HTTP-listener observation from one coherent cell.
    ///
    /// Contributor implementations must copy these values under the same
    /// generation/admission synchronization; exporters do not construct live state.
    #[must_use]
    pub fn http_connections(
        captured_at: Instant,
        configuration_generation: u64,
        profile: OperatorProfile,
        lifecycle: OperatorLifecycle,
        connections: OperatorConnectionCapacity,
        counters: OperatorConnectionCounters,
    ) -> Self {
        let (readiness, reason) = match lifecycle {
            OperatorLifecycle::Starting => (
                OperatorReadiness::Starting,
                Some(OperatorReason::StartupPending),
            ),
            OperatorLifecycle::Running if connections.limit == 0 => (
                OperatorReadiness::NotReady,
                Some(OperatorReason::ConnectionCapacityDisabled),
            ),
            OperatorLifecycle::Running => (OperatorReadiness::Ready, None),
            OperatorLifecycle::Stopping => (
                OperatorReadiness::Stopping,
                Some(OperatorReason::ListenerStopping),
            ),
            OperatorLifecycle::Stopped => (
                OperatorReadiness::NotReady,
                Some(OperatorReason::ListenerStopped),
            ),
        };
        Self {
            schema_version: Self::SCHEMA_VERSION,
            captured_at,
            configuration_generation,
            profile,
            lifecycle,
            readiness,
            reasons: [
                reason,
                connections
                    .is_saturated()
                    .then_some(OperatorReason::ConnectionCapacitySaturated),
                None,
            ],
            contributor: OperatorHttpConnections {
                connections,
                counters,
            },
        }
    }

    /// Fixed HTTP reason slots, preserving the listener's const array API.
    #[must_use]
    pub const fn reasons(&self) -> &[Option<OperatorReason>; 2] {
        self.reasons
            .first_chunk()
            .expect("HTTP snapshot always contains its two fixed reason slots")
    }

    /// Connection capacity charged at the same capture generation.
    #[must_use]
    pub const fn connections(&self) -> OperatorConnectionCapacity {
        self.contributor.connections
    }

    /// Fixed counters, with an explicit saturation indicator.
    #[must_use]
    pub const fn counters(&self) -> OperatorConnectionCounters {
        self.contributor.counters
    }
}

impl OperatorSnapshot<OperatorExecutorCapacity> {
    /// Constructs a bounded client observation from one coherent executor cell.
    ///
    /// Counts describe retained charges at capture. Expired correlations and
    /// abandoned owners remain charged until the executor's ordinary maintenance
    /// retires them; snapshot collection never performs that maintenance.
    #[must_use]
    pub fn request_executor(
        captured_at: Instant,
        configuration_generation: u64,
        profile: OperatorProfile,
        state: OperatorExecutorState,
        requests: OperatorRequestCapacity,
        correlations: OperatorCorrelationCapacity,
    ) -> Self {
        let (lifecycle, readiness, reason) = match state {
            OperatorExecutorState::Failed => (
                OperatorLifecycle::Stopped,
                OperatorReadiness::NotReady,
                Some(OperatorReason::ExecutorFailed),
            ),
            OperatorExecutorState::Stopped => (
                OperatorLifecycle::Stopped,
                OperatorReadiness::NotReady,
                Some(OperatorReason::ExecutorStopped),
            ),
            OperatorExecutorState::GenerationExhausted => (
                OperatorLifecycle::Running,
                OperatorReadiness::NotReady,
                Some(OperatorReason::ExecutorGenerationExhausted),
            ),
            OperatorExecutorState::Running if requests.limit == 0 => (
                OperatorLifecycle::Running,
                OperatorReadiness::NotReady,
                Some(OperatorReason::RequestCapacityDisabled),
            ),
            OperatorExecutorState::Running if correlations.limit == 0 => (
                OperatorLifecycle::Running,
                OperatorReadiness::NotReady,
                Some(OperatorReason::CorrelationCapacityDisabled),
            ),
            OperatorExecutorState::Running => {
                (OperatorLifecycle::Running, OperatorReadiness::Ready, None)
            }
        };
        Self {
            schema_version: OperatorSnapshot::SCHEMA_VERSION,
            captured_at,
            configuration_generation,
            profile,
            lifecycle,
            readiness,
            reasons: [
                reason,
                requests
                    .is_saturated()
                    .then_some(OperatorReason::RequestCapacitySaturated),
                correlations
                    .is_saturated()
                    .then_some(OperatorReason::CorrelationCapacitySaturated),
            ],
            contributor: OperatorExecutorCapacity {
                requests,
                correlations,
            },
        }
    }

    /// Fixed executor reason slots: structural state, requests, and correlations.
    #[must_use]
    pub const fn reasons(&self) -> &[Option<OperatorReason>; 3] {
        &self.reasons
    }

    /// In-flight and deferred-control charges at this capture generation.
    #[must_use]
    pub const fn requests(&self) -> OperatorRequestCapacity {
        self.contributor.requests
    }

    /// Pending and retired correlation charges at this capture generation.
    #[must_use]
    pub const fn correlations(&self) -> OperatorCorrelationCapacity {
        self.contributor.correlations
    }
}

impl OperatorSnapshot<OperatorStdioOutput> {
    /// Constructs a bounded observation copied from one stdio output cell.
    #[must_use]
    pub fn stdio_output(
        captured_at: Instant,
        configuration_generation: u64,
        profile: OperatorProfile,
        lifecycle: OperatorLifecycle,
        output: OperatorStdioOutput,
    ) -> Self {
        let (readiness, reason) = if output.failed {
            (
                OperatorReadiness::NotReady,
                Some(OperatorReason::OutputFailed),
            )
        } else {
            match lifecycle {
                OperatorLifecycle::Starting => (
                    OperatorReadiness::Starting,
                    Some(OperatorReason::StartupPending),
                ),
                OperatorLifecycle::Running
                    if output.capacity.frame_limit == 0 || output.capacity.byte_limit == 0 =>
                {
                    (
                        OperatorReadiness::NotReady,
                        Some(OperatorReason::OutputCapacityDisabled),
                    )
                }
                OperatorLifecycle::Running => (OperatorReadiness::Ready, None),
                OperatorLifecycle::Stopping => (
                    OperatorReadiness::Stopping,
                    Some(OperatorReason::OutputStopping),
                ),
                OperatorLifecycle::Stopped => (
                    OperatorReadiness::NotReady,
                    Some(OperatorReason::OutputStopped),
                ),
            }
        };
        Self {
            schema_version: OperatorSnapshot::SCHEMA_VERSION,
            captured_at,
            configuration_generation,
            profile,
            lifecycle,
            readiness,
            reasons: [
                reason,
                output
                    .capacity
                    .frames_saturated()
                    .then_some(OperatorReason::OutputFrameCapacitySaturated),
                output
                    .capacity
                    .bytes_saturated()
                    .then_some(OperatorReason::OutputByteCapacitySaturated),
            ],
            contributor: output,
        }
    }

    /// Fixed slots for structural state, frame saturation, and byte saturation.
    #[must_use]
    pub const fn reasons(&self) -> &[Option<OperatorReason>; 3] {
        &self.reasons
    }
}

impl OperatorSnapshot<OperatorTaskStore> {
    /// Tasks add a distinct contributor; existing connection/executor/output
    /// snapshots retain their established schema version and field semantics.
    pub const TASK_SCHEMA_VERSION: u32 = 4;

    /// Constructs a Task-store observation from one coherent admission boundary.
    ///
    /// A live store remains structurally ready while saturated. No Task service,
    /// listener, credential, or durable-recovery readiness is inferred here.
    #[must_use]
    pub fn task_store(
        captured_at: Instant,
        configuration_generation: u64,
        contributor: OperatorTaskStore,
    ) -> Self {
        Self {
            schema_version: Self::TASK_SCHEMA_VERSION,
            captured_at,
            configuration_generation,
            profile: OperatorProfile::Modern,
            lifecycle: OperatorLifecycle::Running,
            readiness: OperatorReadiness::Ready,
            reasons: [
                (contributor.storage.is_saturated()
                    || contributor.storage.saturated_owner_partitions > 0)
                    .then_some(OperatorReason::TaskStorageCapacitySaturated),
                (contributor.execution.is_saturated()
                    || contributor.execution.saturated_owner_partitions > 0)
                    .then_some(OperatorReason::TaskExecutionCapacitySaturated),
                contributor
                    .retention
                    .is_saturated()
                    .then_some(OperatorReason::TaskRetentionCapacitySaturated),
            ],
            contributor,
        }
    }

    /// Fixed Task pressure slots: retained storage, executions, and audit retention.
    #[must_use]
    pub const fn reasons(&self) -> &[Option<OperatorReason>; 3] {
        &self.reasons
    }
}

/// Thread-safe server statistics collector.
#[derive(Debug, Clone)]
pub struct ServerStats {
    inner: Arc<ServerStatsInner>,
}

#[derive(Debug)]
struct ServerStatsInner {
    start_time: Instant,
    successful_requests: AtomicU64,
    failed_requests: AtomicU64,
    cancelled_requests: AtomicU64,
    tool_calls: AtomicU64,
    resource_reads: AtomicU64,
    prompt_gets: AtomicU64,
    list_operations: AtomicU64,
    // Each sample fits in u64 microseconds, but their sum can require 128
    // bits. Only a carry needs a second atomic write on the request path.
    latency_micros_low: AtomicU64,
    latency_micros_high: AtomicU64,
    max_latency_micros: AtomicU64,
    min_latency_micros: AtomicU64,
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    bytes_received: AtomicU64,
    bytes_sent: AtomicU64,
}

impl Default for ServerStats {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerStats {
    /// Create a new metrics collector with zeroed counters.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ServerStatsInner {
                start_time: Instant::now(),
                successful_requests: AtomicU64::new(0),
                failed_requests: AtomicU64::new(0),
                cancelled_requests: AtomicU64::new(0),
                tool_calls: AtomicU64::new(0),
                resource_reads: AtomicU64::new(0),
                prompt_gets: AtomicU64::new(0),
                list_operations: AtomicU64::new(0),
                latency_micros_low: AtomicU64::new(0),
                latency_micros_high: AtomicU64::new(0),
                max_latency_micros: AtomicU64::new(0),
                min_latency_micros: AtomicU64::new(u64::MAX),
                active_connections: AtomicUsize::new(0),
                total_connections: AtomicU64::new(0),
                bytes_received: AtomicU64::new(0),
                bytes_sent: AtomicU64::new(0),
            }),
        }
    }

    /// Record a completed request.
    pub fn record_request(&self, method: &str, latency: Duration, success: bool) {
        self.record_request_base(method, latency);
        if success {
            self.inner
                .successful_requests
                .fetch_add(1, Ordering::Release);
        } else {
            self.inner.failed_requests.fetch_add(1, Ordering::Release);
        }
    }

    /// Record a cancelled request.
    pub fn record_cancelled(&self, method: &str, latency: Duration) {
        self.record_request_base(method, latency);
        self.inner
            .cancelled_requests
            .fetch_add(1, Ordering::Release);
    }

    /// Record a new client connection.
    pub fn connection_opened(&self) {
        self.inner
            .active_connections
            .fetch_add(1, Ordering::Relaxed);
        self.inner.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a closed client connection.
    pub fn connection_closed(&self) {
        let mut current = self.inner.active_connections.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return;
            }
            match self.inner.active_connections.compare_exchange_weak(
                current,
                current - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(next) => current = next,
            }
        }
    }

    /// Add to the received byte counter, saturating at `u64::MAX`.
    pub fn add_bytes_received(&self, bytes: u64) {
        Self::add_bytes(&self.inner.bytes_received, bytes);
    }

    /// Add to the sent byte counter, saturating at `u64::MAX`.
    pub fn add_bytes_sent(&self, bytes: u64) {
        Self::add_bytes(&self.inner.bytes_sent, bytes);
    }

    fn add_bytes(counter: &AtomicU64, bytes: u64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(current.saturating_add(bytes))
        });
    }

    /// Samples the counters without stopping concurrent writers.
    ///
    /// Request totals are derived from the displayed outcomes. Method counts
    /// and latencies can include concurrent operations still being recorded.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        // Writers publish the outcome after the latency and method counters.
        let successful_requests = self.inner.successful_requests.load(Ordering::Acquire);
        let failed_requests = self.inner.failed_requests.load(Ordering::Acquire);
        let cancelled_requests = self.inner.cancelled_requests.load(Ordering::Acquire);
        let total = successful_requests
            .saturating_add(failed_requests)
            .saturating_add(cancelled_requests);
        let (min_latency, avg_latency, max_latency) = if total == 0 {
            (0, 0, 0)
        } else {
            let low = self.inner.latency_micros_low.load(Ordering::Relaxed);
            let high = self.inner.latency_micros_high.load(Ordering::Relaxed);
            let sum = (u128::from(high) << 64) | u128::from(low);
            let mean = u64::try_from(sum / u128::from(total)).unwrap_or(u64::MAX);
            let min = self.inner.min_latency_micros.load(Ordering::Relaxed);
            let max = self.inner.max_latency_micros.load(Ordering::Relaxed);
            // The sum and denominator can straddle a writer. Keep the
            // reported mean within the sampled range even during a carry.
            (min, mean.clamp(min, max), max)
        };

        StatsSnapshot {
            uptime: self.inner.start_time.elapsed(),
            total_requests: total,
            successful_requests,
            failed_requests,
            cancelled_requests,
            tool_calls: self.inner.tool_calls.load(Ordering::Relaxed),
            resource_reads: self.inner.resource_reads.load(Ordering::Relaxed),
            prompt_gets: self.inner.prompt_gets.load(Ordering::Relaxed),
            list_operations: self.inner.list_operations.load(Ordering::Relaxed),
            avg_latency: Duration::from_micros(avg_latency),
            max_latency: Duration::from_micros(max_latency),
            min_latency: Duration::from_micros(min_latency),
            active_connections: self.inner.active_connections.load(Ordering::Relaxed),
            total_connections: self.inner.total_connections.load(Ordering::Relaxed),
            bytes_received: self.inner.bytes_received.load(Ordering::Relaxed),
            bytes_sent: self.inner.bytes_sent.load(Ordering::Relaxed),
        }
    }

    fn record_request_base(&self, method: &str, latency: Duration) {
        if method.starts_with("tools/") {
            self.inner.tool_calls.fetch_add(1, Ordering::Relaxed);
        } else if method.starts_with("resources/") {
            self.inner.resource_reads.fetch_add(1, Ordering::Relaxed);
        } else if method.starts_with("prompts/") {
            self.inner.prompt_gets.fetch_add(1, Ordering::Relaxed);
        }

        if method == "list" || method.ends_with("/list") {
            self.inner.list_operations.fetch_add(1, Ordering::Relaxed);
        }

        let micros = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        let previous = self
            .inner
            .latency_micros_low
            .fetch_add(micros, Ordering::Relaxed);
        if previous.checked_add(micros).is_none() {
            self.inner
                .latency_micros_high
                .fetch_add(1, Ordering::Relaxed);
        }
        self.inner
            .max_latency_micros
            .fetch_max(micros, Ordering::Relaxed);
        self.inner
            .min_latency_micros
            .fetch_min(micros, Ordering::Relaxed);
    }
}

/// Sampled server statistics. The method families include list operations.
#[derive(Debug, Clone)]
pub struct StatsSnapshot {
    pub uptime: Duration,
    pub total_requests: u64,
    pub successful_requests: u64,
    pub failed_requests: u64,
    pub cancelled_requests: u64,
    /// All requests under `tools/`, including `tools/list`.
    pub tool_calls: u64,
    /// All requests under `resources/`, including subscriptions and lists.
    pub resource_reads: u64,
    /// All requests under `prompts/`, including `prompts/list`.
    pub prompt_gets: u64,
    /// Requests whose last method segment is exactly `list`.
    pub list_operations: u64,
    pub avg_latency: Duration,
    pub max_latency: Duration,
    pub min_latency: Duration,
    pub active_connections: usize,
    pub total_connections: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    // These exact source forms were supported by the HTTP-only snapshot API.
    // Keep inference and const-array compatibility when adding contributors.
    const _: u32 = OperatorSnapshot::SCHEMA_VERSION;

    const fn http_reasons(snapshot: &OperatorSnapshot) -> &[Option<OperatorReason>; 2] {
        snapshot.reasons()
    }

    #[test]
    fn task_operator_schema_and_pressure_are_separate_from_listener_readiness() {
        let contributor = OperatorTaskStore {
            states: OperatorTaskStates {
                completed: 1,
                ..OperatorTaskStates::default()
            },
            storage: OperatorTaskStorage {
                task_limit: 2,
                retained_tasks: 1,
                byte_limit: 10,
                retained_bytes: 4,
                reserved_terminal_bytes: 1,
                owner_task_limit: 1,
                owner_byte_limit: 5,
                owner_partitions: 1,
                saturated_owner_partitions: 1,
            },
            execution: OperatorTaskExecution {
                limit: 2,
                reserved: 1,
                owner_limit: 1,
                owner_partitions: 1,
                saturated_owner_partitions: 1,
            },
            retention: OperatorTaskRetention {
                record_limit: 1,
                retained_records: 1,
                byte_limit: 10,
                retained_bytes: 5,
            },
        };
        let now = Instant::now();
        let snapshot = OperatorSnapshot::task_store(now, 9, contributor);
        assert_eq!(snapshot.schema_version(), 4);
        assert_eq!(OperatorSnapshot::SCHEMA_VERSION, 3);
        assert_eq!(snapshot.configuration_generation(), 9);
        assert_eq!(snapshot.captured_at(), now);
        assert_eq!(snapshot.profile(), OperatorProfile::Modern);
        assert_eq!(snapshot.readiness(), OperatorReadiness::Ready);
        assert_eq!(snapshot.lifecycle(), OperatorLifecycle::Running);
        assert_eq!(*snapshot.contributor(), contributor);
        assert_eq!(
            snapshot.reasons(),
            &[
                Some(OperatorReason::TaskStorageCapacitySaturated),
                Some(OperatorReason::TaskExecutionCapacitySaturated),
                Some(OperatorReason::TaskRetentionCapacitySaturated),
            ]
        );
        assert!(!contributor.storage.is_saturated());
        assert!(!contributor.execution.is_saturated());
        assert!(contributor.retention.is_saturated());
    }

    #[test]
    fn task_operator_byte_accounting_never_hides_overflow() {
        let storage = OperatorTaskStorage {
            task_limit: 2,
            byte_limit: usize::MAX,
            retained_bytes: usize::MAX - 1,
            reserved_terminal_bytes: 1,
            ..OperatorTaskStorage::default()
        };
        assert_eq!(storage.charged_bytes(), usize::MAX);
        assert!(storage.is_saturated());
        assert!(!storage.overflowed());
        let overflowed = OperatorTaskStorage {
            reserved_terminal_bytes: 2,
            ..storage
        };
        assert_eq!(overflowed.charged_bytes(), usize::MAX);
        assert!(overflowed.overflowed());
    }

    #[test]
    fn operator_snapshot_keeps_structural_readiness_distinct_from_saturation() {
        let now = Instant::now();
        for profile in [
            OperatorProfile::Modern,
            OperatorProfile::Legacy2024,
            OperatorProfile::Auto,
        ] {
            for (lifecycle, readiness, reason) in [
                (
                    OperatorLifecycle::Starting,
                    OperatorReadiness::Starting,
                    Some(OperatorReason::StartupPending),
                ),
                (OperatorLifecycle::Running, OperatorReadiness::Ready, None),
                (
                    OperatorLifecycle::Stopping,
                    OperatorReadiness::Stopping,
                    Some(OperatorReason::ListenerStopping),
                ),
                (
                    OperatorLifecycle::Stopped,
                    OperatorReadiness::NotReady,
                    Some(OperatorReason::ListenerStopped),
                ),
            ] {
                for reserved in [0, 1] {
                    let snapshot = OperatorSnapshot::http_connections(
                        now,
                        7,
                        profile,
                        lifecycle,
                        OperatorConnectionCapacity {
                            limit: 1,
                            active: 0,
                            reserved,
                        },
                        OperatorConnectionCounters::default(),
                    );
                    assert_eq!(snapshot.readiness(), readiness);
                    assert_eq!(snapshot.reasons()[0], reason);
                    assert_eq!(snapshot.connections().is_saturated(), reserved == 1);
                    assert_eq!(
                        snapshot.reasons()[1],
                        (reserved == 1).then_some(OperatorReason::ConnectionCapacitySaturated)
                    );
                    assert_eq!(snapshot.configuration_generation(), 7);
                    assert_eq!(snapshot.captured_at(), now);
                    assert_eq!(snapshot.profile(), profile);
                    assert_eq!(http_reasons(&snapshot).len(), 2);
                    assert_eq!(snapshot.schema_version(), OperatorSnapshot::SCHEMA_VERSION);
                    assert_eq!(snapshot.contributor().connections, snapshot.connections());
                    assert_eq!(snapshot.contributor().counters, snapshot.counters());
                }
            }
            let disabled = OperatorSnapshot::http_connections(
                now,
                8,
                profile,
                OperatorLifecycle::Running,
                OperatorConnectionCapacity {
                    limit: 0,
                    active: 0,
                    reserved: 0,
                },
                OperatorConnectionCounters::default(),
            );
            assert_eq!(disabled.readiness(), OperatorReadiness::NotReady);
            assert_eq!(
                disabled.reasons()[0],
                Some(OperatorReason::ConnectionCapacityDisabled)
            );
        }
    }

    #[test]
    fn executor_capacity_arithmetic_saturates_without_hiding_overflow() {
        let requests = OperatorRequestCapacity {
            limit: usize::MAX,
            pending: usize::MAX - 1,
            deferred_controls: 1,
        };
        assert_eq!(requests.in_use(), usize::MAX);
        assert!(requests.is_saturated());
        assert!(!requests.overflowed());
        let overflowed = OperatorRequestCapacity {
            deferred_controls: 2,
            ..requests
        };
        assert_eq!(overflowed.in_use(), usize::MAX);
        assert!(overflowed.overflowed());

        let correlations = OperatorCorrelationCapacity {
            limit: usize::MAX,
            pending: usize::MAX - 2,
            tombstones: 1,
            retained_terminals: 1,
        };
        assert_eq!(correlations.in_use(), usize::MAX);
        assert!(correlations.is_saturated());
        assert!(!correlations.overflowed());
        for overflowed in [
            OperatorCorrelationCapacity {
                retained_terminals: 2,
                ..correlations
            },
            OperatorCorrelationCapacity {
                tombstones: 3,
                ..correlations
            },
        ] {
            assert_eq!(overflowed.in_use(), usize::MAX);
            assert!(overflowed.overflowed());
        }
    }

    #[test]
    fn list_counts_require_a_complete_method_segment() {
        let stats = ServerStats::new();
        for name in [
            "tools/list",
            "resources/templates/list",
            "roots/list",
            "list",
        ] {
            stats.record_request(name, Duration::ZERO, true);
        }
        stats.record_cancelled("prompts/list", Duration::ZERO);
        assert_eq!(stats.snapshot().list_operations, 5);
        for name in [
            "tools/listen",
            "custom/playlist",
            "notifications/tools/list_changed",
            "list/other",
            "",
        ] {
            stats.record_request(name, Duration::ZERO, false);
        }
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.list_operations, 5);
        assert_eq!(snapshot.total_requests, 10);
        assert_eq!(snapshot.tool_calls, 2);
        assert_eq!(snapshot.resource_reads, 1);
        assert_eq!(snapshot.prompt_gets, 1);
    }

    #[test]
    fn byte_totals_saturate_independently() {
        let stats = ServerStats::new();
        stats.add_bytes_received(u64::MAX - 1);
        stats.add_bytes_sent(1);
        assert_eq!(stats.snapshot().bytes_received, u64::MAX - 1);
        stats.add_bytes_received(2);
        assert_eq!(stats.snapshot().bytes_received, u64::MAX);
        assert_eq!(stats.snapshot().bytes_sent, 1);
        stats.add_bytes_sent(u64::MAX - 1);
        assert_eq!(stats.snapshot().bytes_sent, u64::MAX);
        stats.add_bytes_sent(1);
        stats.add_bytes_received(1);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.bytes_sent, u64::MAX);
        assert_eq!(snapshot.bytes_received, u64::MAX);
    }

    #[test]
    fn latency_extremes_distinguish_empty_from_saturated_samples() {
        let stats = ServerStats::new();
        let limit = Duration::from_micros(u64::MAX);
        assert_eq!(stats.snapshot().min_latency, Duration::ZERO);
        stats.record_request("ping", limit, true);
        assert_eq!(stats.snapshot().min_latency, limit);
        stats.record_cancelled("ping", Duration::MAX);
        let pair = stats.snapshot();
        assert_eq!(pair.min_latency, limit);
        assert_eq!(pair.avg_latency, limit);
        assert_eq!(pair.max_latency, limit);
        stats.record_request("ping", Duration::ZERO, false);
        let mixed = stats.snapshot();
        assert_eq!(mixed.min_latency, Duration::ZERO);
        assert_eq!(mixed.avg_latency, Duration::from_micros(u64::MAX / 3 * 2));
        assert_eq!(mixed.max_latency, limit);
    }

    #[test]
    fn concurrent_snapshots_count_each_outcome_once() {
        let stats = ServerStats::new();
        let writer = stats.clone();
        stats.record_request("ping", Duration::from_millis(1), true);
        stats.record_request("ping", Duration::from_millis(2), false);
        stats.record_cancelled("ping", Duration::from_millis(3));

        // Deterministically sample between a fourth writer's measurements
        // and its outcome publication, without depending on thread timing.
        writer.record_request_base("tools/call", Duration::from_millis(4));
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.tool_calls, 1);
        assert_eq!(snapshot.total_requests, 3);
        assert_eq!(snapshot.successful_requests, 1);
        assert_eq!(snapshot.failed_requests, 1);
        assert_eq!(snapshot.cancelled_requests, 1);
        assert!(snapshot.min_latency <= snapshot.avg_latency);
        assert!(snapshot.avg_latency <= snapshot.max_latency);
    }

    #[test]
    fn shared_statistics_keep_success_failure_and_cancellation_distinct() {
        let stats = ServerStats::new();
        let second_owner = stats.clone();
        stats.record_request("tools/call", Duration::from_millis(12), true);
        second_owner.record_request("tools/call", Duration::from_millis(6), false);
        second_owner.record_cancelled("resources/read", Duration::from_millis(3));

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.total_requests, 3);
        assert_eq!(snapshot.successful_requests, 1);
        assert_eq!(snapshot.failed_requests, 1);
        assert_eq!(snapshot.cancelled_requests, 1);
        assert_eq!(snapshot.tool_calls, 2);
        assert_eq!(snapshot.resource_reads, 1);
        assert_eq!(snapshot.avg_latency, Duration::from_millis(7));
        assert_eq!(snapshot.min_latency, Duration::from_millis(3));
        assert_eq!(snapshot.max_latency, Duration::from_millis(12));
        assert_eq!(second_owner.snapshot().total_requests, 3);
    }

    #[test]
    fn independent_collectors_do_not_share_counters_or_underflow_connections() {
        let active = ServerStats::new();
        let separate = ServerStats::new();
        active.connection_opened();
        active.add_bytes_received(128);
        active.add_bytes_sent(64);
        active.connection_closed();
        active.connection_closed();

        let snapshot = active.snapshot();
        assert_eq!(snapshot.total_connections, 1);
        assert_eq!(snapshot.active_connections, 0);
        assert_eq!(snapshot.bytes_received, 128);
        assert_eq!(snapshot.bytes_sent, 64);
        let untouched = separate.snapshot();
        assert_eq!(untouched.total_connections, 0);
        assert_eq!(untouched.bytes_received, 0);
        assert_eq!(untouched.bytes_sent, 0);
        assert_eq!(untouched.avg_latency, Duration::ZERO);
        assert_eq!(untouched.min_latency, Duration::ZERO);
        assert_eq!(untouched.max_latency, Duration::ZERO);
    }
}
