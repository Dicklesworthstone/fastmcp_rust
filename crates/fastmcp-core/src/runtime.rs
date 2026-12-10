//! Minimal runtime helpers for FastMCP.
//!
//! This module provides the [`ProcessGenerationGuard`] that every
//! process-local protector, handle store, limiter, and supervisor must be
//! bound to before it becomes usable (FND-04), plus caller-context polling and
//! blocking-lane diagnostics.
//!
//! # Test runtime
//!
//! The `block_on` helper and its private runtime are compiled only for this
//! crate's unit tests or with the explicit `test-runtime` feature. Workspace
//! test consumers activate that feature through dev-dependencies; no product
//! feature or normal dependency enables it. The ordinary library has neither
//! a private runtime nor a `block_on` export.
//!
//! Applications own their top-level asupersync runtime and supply its `Cx`.
//! The macros await handler futures directly. [`poll_on_cx`] retains the
//! supplied runtime's drivers, identity, cancellation, and capability ceiling;
//! it does not construct or re-enter a runtime.

/// Process-bound authenticated encryption for ephemeral protected state.
pub mod envelope;

use std::cell::Cell;
#[cfg(any(test, feature = "test-runtime"))]
use std::cell::OnceCell;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::OnceLock;

use asupersync::cx::cap::{CapMask, CapSet, CapSetRuntimeMask};
#[cfg(any(test, feature = "test-runtime"))]
use asupersync::runtime::reactor::create_reactor;
#[cfg(any(test, feature = "test-runtime"))]
use asupersync::runtime::{Runtime, RuntimeBuilder};

use crate::crypto::{RandomDrawError, SECURITY_IDENTIFIER_BYTES, draw_security_identifier};

/// Whether a live-memory clone of this process is detectable from inside it.
///
/// It is not, and no amount of process-local bookkeeping changes that.
/// `fork()` gives the child a new PID, so [`ProcessGenerationGuard`] catches
/// it. Process-memory checkpoint/restore (CRIU), a VM snapshot, or a container
/// clone duplicate the PID *and* every byte of process memory, including the
/// install nonce below. The duplicate is bit-identical to the original and
/// cannot be told apart by any observation the duplicated code can make.
///
/// This constant exists so that a caller reasoning about replay, nonce, or
/// one-use state has to read the boundary rather than assume a PID check
/// covers it. See [`SnapshotCloneStance`] for the deployment-level answer.
pub const SNAPSHOT_CLONE_IS_DETECTABLE: bool = false;

/// Identity of one process generation.
///
/// Two generations compare equal only when the operating-system process
/// identity *and* the random nonce drawn at install time both match. The
/// nonce closes the PID-reuse window: a later process that happens to be
/// assigned the same PID draws its own nonce and therefore never inherits a
/// previous generation's authority.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProcessGeneration {
    pid: u32,
    nonce: [u8; SECURITY_IDENTIFIER_BYTES],
    generation: u64,
}

impl ProcessGeneration {
    /// The operating-system process identifier recorded for this generation.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// The monotonically increasing generation ordinal within one process image.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The random install nonce that distinguishes this generation from a
    /// later process that reuses the same PID.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; SECURITY_IDENTIFIER_BYTES] {
        &self.nonce
    }

    /// Builds a generation record for an explicitly supplied identity.
    ///
    /// This constructs a *claim*, never an authority: the value it returns
    /// can only ever be an argument to [`Self::admit`], which is the same
    /// predicate the live path runs. It exists so that a conformance caller
    /// can exercise PID and generation divergence on a target where a real
    /// `fork()` is unavailable, without the evaluator reimplementing the
    /// predicate it is supposed to be testing.
    #[must_use]
    pub const fn observed(
        pid: u32,
        nonce: [u8; SECURITY_IDENTIFIER_BYTES],
        generation: u64,
    ) -> Self {
        Self {
            pid,
            nonce,
            generation,
        }
    }

    /// Admits `observed` against this recorded generation, failing closed on
    /// any divergence.
    ///
    /// This is the single predicate behind every process-local check. The
    /// live path in [`ProcessBoundToken::verify`] calls it with the identity
    /// read from the operating system; a conformance caller may call it with
    /// a simulated identity. Both run the same comparison, so a simulated
    /// rejection is evidence about the shipped rule rather than about a
    /// test-only mirror of it.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessGenerationError::ForkDetected`] when the process
    /// identity differs, and [`ProcessGenerationError::GenerationMismatch`]
    /// when the ordinal differs within the same process identity.
    pub fn admit(&self, observed: Self) -> Result<(), ProcessGenerationError> {
        if self.pid != observed.pid || self.nonce != observed.nonce {
            return Err(ProcessGenerationError::ForkDetected {
                installed_pid: self.pid,
                observed_pid: observed.pid,
                generation: self.generation,
            });
        }
        if self.generation != observed.generation {
            return Err(ProcessGenerationError::GenerationMismatch {
                expected: self.generation,
                observed: observed.generation,
            });
        }
        Ok(())
    }
}

impl fmt::Debug for ProcessGeneration {
    /// Prints the PID and ordinal but never the nonce.
    ///
    /// The nonce is the value that distinguishes an inherited record from a
    /// legitimate one; logging it would hand an attacker with log access the
    /// one input needed to forge a `ProcessGeneration` that passes admission.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessGeneration")
            .field("pid", &self.pid)
            .field("generation", &self.generation)
            .field("nonce", &"<redacted>")
            .finish()
    }
}

/// Why a process-generation check failed closed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProcessGenerationError {
    /// The observed process identity differs from the installed one. This is
    /// what a post-initialization `fork()` looks like from inside the child.
    ForkDetected {
        /// PID recorded when the guard was installed.
        installed_pid: u32,
        /// PID observed at the failing check.
        observed_pid: u32,
        /// Generation ordinal recorded at install.
        generation: u64,
    },
    /// The process identity matched but the generation ordinal did not.
    GenerationMismatch {
        /// Ordinal recorded at install.
        expected: u64,
        /// Ordinal presented by the caller.
        observed: u64,
    },
    /// A process-local resource was used before the guard was installed.
    NotInstalled,
    /// The operating-system entropy source refused the install nonce draw.
    EntropyUnavailable(RandomDrawError),
    /// The deployment permits live-memory cloning without either disabling
    /// ephemeral process-local protected state or supplying a conforming
    /// external epoch.
    SnapshotCloneDeploymentUnsupported,
}

impl fmt::Display for ProcessGenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForkDetected {
                installed_pid,
                observed_pid,
                generation,
            } => write!(
                formatter,
                "process generation {generation} was installed in pid {installed_pid} but is \
                 being used from pid {observed_pid}; inherited runtime, key, continuation, \
                 quota and supervisor state is not usable after fork — the child must exec or \
                 build a wholly new FastMCP instance"
            ),
            Self::GenerationMismatch { expected, observed } => write!(
                formatter,
                "process generation mismatch: resource carries generation {observed} but the \
                 installed generation is {expected}"
            ),
            Self::NotInstalled => formatter
                .write_str("process-local state was used before ProcessGenerationGuard::install()"),
            Self::EntropyUnavailable(source) => write!(
                formatter,
                "process generation nonce could not be drawn: {source}"
            ),
            Self::SnapshotCloneDeploymentUnsupported => formatter.write_str(
                "deployment permits live-memory snapshot/CRIU/VM/container cloning but neither \
                 disables ephemeral process-local protected state nor supplies a \
                 rollback-and-clone-resistant external epoch; process-local replay and nonce \
                 safety cannot be claimed under such cloning",
            ),
        }
    }
}

impl std::error::Error for ProcessGenerationError {}

/// An external epoch source that survives live-memory cloning.
///
/// Both dimensions are required. A monotone counter that a snapshot can roll
/// back is not rollback-resistant, and a counter that two restored clones can
/// read identically is not clone-resistant. Either hole reinstates exactly the
/// replay the epoch was introduced to prevent, so a stance carrying an epoch
/// that is not both is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExternalEpoch {
    rollback_resistant: bool,
    clone_resistant: bool,
}

impl ExternalEpoch {
    /// Declares an external epoch with its two required properties.
    #[must_use]
    pub const fn new(rollback_resistant: bool, clone_resistant: bool) -> Self {
        Self {
            rollback_resistant,
            clone_resistant,
        }
    }

    /// Whether this epoch satisfies both requirements.
    #[must_use]
    pub const fn is_conforming(&self) -> bool {
        self.rollback_resistant && self.clone_resistant
    }
}

/// What the deployment guarantees about live-memory cloning.
///
/// [`SNAPSHOT_CLONE_IS_DETECTABLE`] is `false`, so this is a declaration the
/// operator makes, not something the process can measure. It is admitted by
/// [`ProcessGenerationGuard::admit_snapshot_stance`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnapshotCloneStance {
    /// The deployment guarantees the process image is never checkpointed,
    /// snapshotted, or cloned while live.
    NoLiveMemoryCloning,
    /// The deployment permits live-memory cloning.
    LiveMemoryCloningPermitted {
        /// Whether ephemeral process-local protected and continuation state
        /// has been disabled.
        ephemeral_protected_state_disabled: bool,
        /// A conforming persistent provider's external epoch, when present.
        external_epoch: Option<ExternalEpoch>,
    },
}

/// Binds one process-local resource to the installed process generation.
///
/// A protector, handle store, nonce or cursor store, quota registry, or
/// supervisor holds one of these and calls [`Self::verify`] before every
/// operation. The token is `Copy` and carries no authority of its own: it is
/// a record of which generation minted the resource, and it is worthless in
/// any other generation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProcessBoundToken {
    minted_in: ProcessGeneration,
}

impl ProcessBoundToken {
    /// The generation this resource was minted in.
    #[must_use]
    pub const fn minted_in(&self) -> ProcessGeneration {
        self.minted_in
    }

    /// Verifies that this resource is being used in the generation that
    /// minted it, reading the live process identity.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessGenerationError::NotInstalled`] when no guard is
    /// installed, and otherwise whatever [`ProcessGeneration::admit`] returns
    /// for the live identity — in practice
    /// [`ProcessGenerationError::ForkDetected`] in a forked child.
    pub fn verify(&self) -> Result<(), ProcessGenerationError> {
        let installed = ProcessGenerationGuard::installed()
            .ok_or(ProcessGenerationError::NotInstalled)?
            .generation;
        // The live identity keeps the installed nonce and ordinal and takes
        // its PID from the operating system. A fork changes exactly that one
        // field, which is the divergence `admit` is looking for.
        let observed =
            ProcessGeneration::observed(std::process::id(), installed.nonce, installed.generation);
        installed.admit(observed)?;
        self.minted_in.admit(observed)
    }
}

/// Process-wide guard establishing the generation that owns process-local state.
///
/// Install this before any runtime, process-local key, nonce/cursor store,
/// quota registry, or supervisor becomes usable. Every such resource takes a
/// [`ProcessBoundToken`] from [`Self::token`] and verifies it before each
/// operation, so a post-`fork()` child fails closed instead of redrawing a key
/// while retaining inherited ciphertext, continuations, counters, or quota.
///
/// # Boundary
///
/// This detects `fork()`. It does not, and cannot, detect a live-memory clone
/// — see [`SNAPSHOT_CLONE_IS_DETECTABLE`] and [`SnapshotCloneStance`].
pub struct ProcessGenerationGuard {
    generation: ProcessGeneration,
}

static GUARD: OnceLock<ProcessGenerationGuard> = OnceLock::new();

impl ProcessGenerationGuard {
    /// Installs the guard for this process, or returns the one already installed.
    ///
    /// Installation is idempotent within a process image: the first caller
    /// draws the nonce and every later caller observes the same generation.
    /// An inherited guard is verified before it can be returned to a caller.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessGenerationError::EntropyUnavailable`] when the
    /// operating-system entropy source refuses the nonce draw. The guard is
    /// not installed in that case, so process-local state stays unusable
    /// rather than falling back to a predictable nonce. Returns
    /// [`ProcessGenerationError::ForkDetected`] if the installed generation
    /// belongs to another process.
    pub fn install() -> Result<&'static Self, ProcessGenerationError> {
        if let Some(existing) = GUARD.get() {
            existing.verify_current()?;
            return Ok(existing);
        }
        let nonce =
            draw_security_identifier().map_err(ProcessGenerationError::EntropyUnavailable)?;
        let candidate = Self {
            generation: ProcessGeneration {
                pid: std::process::id(),
                nonce: *nonce.as_bytes(),
                generation: 0,
            },
        };
        // A racing installer may win; verify the published generation, not
        // merely the candidate, before making its authority available.
        let installed = GUARD.get_or_init(|| candidate);
        installed.verify_current()?;
        Ok(installed)
    }

    /// Returns the installed guard, or `None` when nothing has installed one.
    #[must_use]
    pub fn installed() -> Option<&'static Self> {
        GUARD.get()
    }

    /// The generation this guard installed.
    #[must_use]
    pub const fn generation(&self) -> ProcessGeneration {
        self.generation
    }

    /// Mints a token binding a process-local resource to this generation.
    #[must_use]
    pub const fn token(&self) -> ProcessBoundToken {
        ProcessBoundToken {
            minted_in: self.generation,
        }
    }

    /// Verifies that the calling code is running in the installed generation.
    ///
    /// # Errors
    ///
    /// See [`ProcessBoundToken::verify`].
    pub fn verify_current(&self) -> Result<(), ProcessGenerationError> {
        self.token().verify()
    }

    /// Admits a deployment's declared stance on live-memory cloning.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessGenerationError::SnapshotCloneDeploymentUnsupported`]
    /// when the deployment permits live-memory cloning but neither disables
    /// ephemeral process-local protected state nor supplies a conforming
    /// external epoch.
    pub fn admit_snapshot_stance(
        stance: SnapshotCloneStance,
    ) -> Result<(), ProcessGenerationError> {
        match stance {
            SnapshotCloneStance::NoLiveMemoryCloning => Ok(()),
            SnapshotCloneStance::LiveMemoryCloningPermitted {
                ephemeral_protected_state_disabled,
                external_epoch,
            } => {
                if ephemeral_protected_state_disabled {
                    return Ok(());
                }
                match external_epoch {
                    Some(epoch) if epoch.is_conforming() => Ok(()),
                    _ => Err(ProcessGenerationError::SnapshotCloneDeploymentUnsupported),
                }
            }
        }
    }
}

/// Upper bound on on-demand blocking threads for the shared bridge runtime.
///
/// The bridge hosts a transport receive pump and any handler the embedder puts
/// on `Cx::spawn_blocking`; it is not a general-purpose worker pool, so the
/// ceiling stays small, host-independent and deterministic. Threads are created
/// only when blocking work is admitted and retire when idle.
#[cfg(any(test, feature = "test-runtime"))]
const MAX_BLOCKING_THREADS: usize = 16;

thread_local! {
    /// Lazily initialized single-thread runtime with a platform I/O reactor.
    ///
    /// The bridge is thread-local because `Runtime::block_on` polls its future
    /// on the calling thread. Sharing one current-thread runtime across
    /// concurrent blocking adapters can couple an adapter to a reactor being
    /// driven by another thread and starve sibling tasks on that runtime.
    #[cfg(any(test, feature = "test-runtime"))]
    static RUNTIME: OnceCell<Runtime> = const { OnceCell::new() };
    static BRIDGE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    /// Whether the live bridge entry on this thread was made from INSIDE a task
    /// context.
    ///
    /// Recorded at entry because that is the only moment it is observable:
    /// `Runtime::block_on` installs its own ambient `Cx` for the duration of the
    /// poll, so afterwards a bridge entered from a task and a bridge entered
    /// from a bare thread look identical.
    static BRIDGE_NESTED_IN_TASK: Cell<bool> = const { Cell::new(false) };
    /// Whether this thread is a dedicated blocking lane whose owner keeps an
    /// async driver running elsewhere.
    ///
    /// A pool thread is never the driver, so bridging an async operation on one
    /// cannot starve the thread that would complete it. Without this
    /// distinction the detection below would reject the paths that work today.
    static BLOCKING_LANE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Declares the current thread a dedicated blocking lane until dropped.
///
/// Set this on threads owned by a blocking pool, never on an async worker: it
/// is an assertion that some OTHER thread is driving the runtime, which is what
/// makes a blocking bridge safe here.
///
/// The declaration belongs to this thread and lasts until every nested guard
/// has been dropped, even when guards are released out of order.
///
/// ```compile_fail
/// fn require_send<T: Send>() {}
/// require_send::<fastmcp_core::runtime::BlockingLaneGuard>();
/// ```
///
/// ```compile_fail
/// fn require_sync<T: Sync>() {}
/// require_sync::<fastmcp_core::runtime::BlockingLaneGuard>();
/// ```
#[must_use = "the lane declaration ends when the guard is dropped"]
pub struct BlockingLaneGuard {
    _thread_bound: PhantomData<Rc<()>>,
}

impl Drop for BlockingLaneGuard {
    fn drop(&mut self) {
        BLOCKING_LANE_DEPTH.with(|depth| {
            depth.set(depth.get().checked_sub(1).expect("blocking lane is active"));
        });
    }
}

/// Enters a dedicated blocking lane on the current thread.
pub fn enter_blocking_lane() -> BlockingLaneGuard {
    BLOCKING_LANE_DEPTH.with(|depth| {
        depth.set(
            depth
                .get()
                .checked_add(1)
                .expect("blocking lane nesting overflow"),
        );
    });
    BlockingLaneGuard {
        _thread_bound: PhantomData,
    }
}

/// Reports whether the current thread is inside an active [`enter_blocking_lane`] guard.
#[must_use]
pub fn in_blocking_lane() -> bool {
    BLOCKING_LANE_DEPTH.with(|depth| depth.get() > 0)
}

/// Reports whether an async operation awaited here is being driven by a bridge
/// that would block the only thread able to complete it.
///
/// True when a blocking bridge was entered from inside a task context on a thread
/// that is not a dedicated blocking lane. In that position the bridge occupies
/// the driver, so an operation whose completion arrives through that driver --
/// a reverse request to the peer, for instance -- can never become ready, and
/// the symptom is a hang with no error and no timeout.
///
/// This reports a POSITION, not an outcome. A caller that can return an error
/// should use it to name the situation instead of parking; it deliberately does
/// not gate [`poll_on_cx`] itself, whose signature has no error channel and whose
/// other uses are unaffected. The test-only `block_on` helper records the same
/// entry condition.
#[must_use]
pub fn bridge_would_starve_its_driver() -> bool {
    BRIDGE_NESTED_IN_TASK.with(Cell::get) && BLOCKING_LANE_DEPTH.with(Cell::get) == 0
}

/// Keeps reentrancy rejection unwind-safe without holding a TLS borrow while
/// user code is polled. A rejected nested entry must not reset the outer entry.
struct BridgeEntry {
    previous_nested_in_task: bool,
}

impl BridgeEntry {
    fn enter() -> Self {
        BRIDGE_ACTIVE.with(|active| {
            assert!(
                !active.replace(true),
                "nested fastmcp_core::runtime::block_on is not supported"
            );
        });
        // Read the ambient context BEFORE the runtime installs its own. A
        // rejected nested entry panics above and never reaches here, so this
        // records only the live entry, and the prior value is restored on drop
        // rather than assumed false.
        Self {
            previous_nested_in_task: BRIDGE_NESTED_IN_TASK
                .with(|nested| nested.replace(asupersync::Cx::is_active())),
        }
    }
}

impl Drop for BridgeEntry {
    fn drop(&mut self) {
        BRIDGE_NESTED_IN_TASK.with(|nested| nested.set(self.previous_nested_in_task));
        BRIDGE_ACTIVE.with(|active| active.set(false));
    }
}

/// Blocks the current thread on the provided future.
///
/// Available only to unit tests or with the explicit `test-runtime` feature.
/// Production callers must own their runtime and pass its `Cx` instead.
///
/// Uses a lazily initialized, per-thread asupersync runtime that has a platform
/// I/O reactor enabled. The runtime's own `block_on` installs an ambient `Cx`
/// carrying the runtime drivers (I/O, timer, blocking pool, entropy,
/// observability) for the duration of the poll, so asupersync networking
/// primitives that look up the driver via `Cx::current()` work correctly.
/// Because we attach the reactor via [`RuntimeBuilder::with_reactor`], that
/// ambient `Cx`'s I/O driver is backed by the calling thread's reactor.
///
/// The process-generation guard is installed before the first runtime is
/// created, including when the caller has not initialized any other FastMCP
/// state. Subsequent calls verify that same generation before touching TLS.
///
/// # Panics
///
/// Panics if the process-generation guard cannot be installed or verified,
/// including in a child of a post-initialization `fork()`. Also panics on
/// recursive calls on the same thread: an already-running current-thread
/// executor cannot safely be driven recursively. Both normal completion and
/// unwinding release the entry so that later independent calls remain usable.
#[cfg(any(test, feature = "test-runtime"))]
pub fn block_on<F: Future>(future: F) -> F::Output {
    // Installation is mandatory, not conditional on another subsystem having
    // installed a guard. Otherwise the first bridge could mint a reactor and
    // blocking pool with no generation record for a forked child to reject.
    ProcessGenerationGuard::install().unwrap_or_else(|error| {
        panic!("refusing to drive a FastMCP runtime across a process generation: {error}")
    });
    let _entry = BridgeEntry::enter();

    RUNTIME.with(|runtime| {
        let runtime = runtime.get_or_init(|| {
            // Create the platform reactor (epoll/kqueue/IOCP). The runtime
            // derives its I/O driver from this reactor, and `Runtime::block_on`
            // installs an ambient `Cx` carrying that driver for each poll.
            let reactor = create_reactor().expect("failed to create platform I/O reactor");

            RuntimeBuilder::current_thread()
                .with_reactor(reactor)
                // A blocking pool is REQUIRED, not an optimization.
                // `Cx::spawn_blocking` falls back to running its closure INLINE
                // when the ambient runtime has none, and the default pool
                // configuration is `max_threads = 0` — no pool at all. A server
                // that puts its receive pump on `Cx::spawn_blocking` (the stdio
                // transport does) would then run that pump on the single worker
                // thread, so the worker can never poll the request-owned child
                // the router spawns for an ordinary request: the first request
                // that admits a child never completes and the process stops
                // answering (GitHub #65).
                //
                // `min_threads = 0` keeps the pool on-demand, so a process that
                // never blocks still starts no extra thread.
                .blocking_threads(0, MAX_BLOCKING_THREADS)
                .build()
                .expect("failed to build asupersync runtime")
        });

        runtime.block_on(future)
    })
}

// Capture the active effect ceiling before installing the explicit caller.
// Cx::set_current preserves the supplied Cx's restrictions, not those of the
// ambient frame it replaces. The ambient context contributes only a ceiling:
// it must not replace the caller's identity, cancellation or runtime drivers.
pub(crate) fn ambient_capability_ceiling() -> CapMask {
    let Some(active) = asupersync::Cx::current() else {
        return CapMask::all();
    };
    let capabilities = active.capabilities();
    let mut ceiling = CapMask::all();
    for (allowed, without_effect) in [
        (
            capabilities.spawn,
            CapSet::<false, true, true, true, true>::MASK,
        ),
        (
            capabilities.time,
            CapSet::<true, false, true, true, true>::MASK,
        ),
        (
            capabilities.entropy,
            CapSet::<true, true, false, true, true>::MASK,
        ),
        (
            capabilities.io,
            CapSet::<true, true, true, false, true>::MASK,
        ),
        (
            capabilities.remote,
            CapSet::<true, true, true, true, false>::MASK,
        ),
    ] {
        if !allowed {
            ceiling = ceiling.intersect(without_effect);
        }
    }
    ceiling
}

/// Runs one synchronous operation with the explicit caller's runtime context
/// while preserving every restriction of the surrounding host.
///
/// The caller supplies identity, budget, cancellation and runtime drivers. The
/// ambient context contributes only an intersecting capability ceiling; a
/// retained, broader caller cannot restore an effect denied by its host.
/// Both context frames are restored on return or unwinding.
///
/// Async drivers must call this for each individual poll. The returned value
/// carries no context guard, so returning a future does not install a context
/// for its later polls. Capture [`asupersync::Cx::current`] inside the operation
/// when a continuation must retain the admitted ceiling across later polls.
pub fn with_caller_context<T>(cx: &asupersync::Cx, operation: impl FnOnce() -> T) -> T {
    let ceiling = ambient_capability_ceiling();
    let _current = asupersync::Cx::set_current(Some(cx.clone()));
    let _restriction = asupersync::Cx::push_restriction(ceiling);
    operation()
}

/// A driver may retain a cancelled timer's registration until its next sweep.
/// Give it a revocable forwarding target instead of the caller's own waker so
/// abandoning a request releases that caller without waiting for the driver.
#[derive(Default)]
pub(crate) struct CallerWakeRegistration {
    target: std::sync::Mutex<Option<std::sync::Arc<CallerWakeTarget>>>,
}

impl CallerWakeRegistration {
    pub(crate) fn replace(&self, target: Option<std::sync::Arc<CallerWakeTarget>>) {
        let previous = std::mem::replace(
            &mut *self
                .target
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            target,
        );
        // A foreign waker destructor may re-enter the registration.
        drop(previous);
    }

    fn forward(&self) {
        // Clone only our Arc while locked. Foreign clone/wake/drop callbacks
        // must never run under the registration mutex. A wake already in
        // flight at revocation may finish, but its target retains its ceiling.
        let target = self
            .target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(target) = target {
            with_caller_context(&target.caller, || {
                if let Some(waker) = target.waker.as_ref() {
                    waker.wake_by_ref();
                }
            });
        }
    }
}

impl std::task::Wake for CallerWakeRegistration {
    fn wake(self: std::sync::Arc<Self>) {
        self.forward();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.forward();
    }
}

pub(crate) struct CallerWakeTarget {
    pub(crate) caller: asupersync::Cx,
    pub(crate) waker: Option<std::task::Waker>,
}

impl Drop for CallerWakeTarget {
    fn drop(&mut self) {
        let waker = self.waker.take();
        with_caller_context(&self.caller, || drop(waker));
    }
}

/// A future whose polling and destruction retain its admitted caller context.
///
/// The initial host ceiling is captured at construction. Each poll retains any
/// further restriction before entering user code, so later polling or cleanup
/// from a wider host cannot restore a denied effect. Destruction also intersects
/// the current host's permissions, while identity,
/// cancellation, budget and drivers still belong to the original caller.
/// No thread-local guard survives a poll, and abandoning the future runs its
/// cleanup with the same authority as its work. Wakers retained by a driver
/// are revoked at completion or abandonment, so delayed registration cleanup
/// cannot retain the caller. No runtime or task is created.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct CallerContextFuture<F: Future> {
    caller: asupersync::Cx,
    future: Option<std::pin::Pin<Box<F>>>,
    wake: std::sync::Arc<CallerWakeRegistration>,
}

impl<F: Future> CallerContextFuture<F> {
    /// Captures the effective caller and takes exclusive ownership of `future`.
    ///
    /// Construct the future itself inside [`with_caller_context`] too if its
    /// factory performs synchronous work that depends on ambient authority.
    pub fn new(cx: &asupersync::Cx, future: F) -> Self {
        let caller = with_caller_context(cx, || {
            asupersync::Cx::current().expect("explicit caller context is installed")
        });
        Self {
            caller,
            future: Some(Box::pin(future)),
            wake: std::sync::Arc::default(),
        }
    }
}

impl<F: Future> fmt::Debug for CallerContextFuture<F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerContextFuture")
            .field("completed", &self.future.is_none())
            .finish_non_exhaustive()
    }
}

impl<F: Future> Future for CallerContextFuture<F> {
    type Output = F::Output;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        task_cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        let caller = this.caller.clone();
        with_caller_context(&caller, || {
            // Latch before entering the user future, including when that poll
            // panics or yields. Later abandonment cannot widen its cleanup.
            this.caller = asupersync::Cx::current().expect("explicit caller context is installed");
            this.wake
                .replace(Some(std::sync::Arc::new(CallerWakeTarget {
                    caller: this.caller.clone(),
                    waker: Some(task_cx.waker().clone()),
                })));
            let waker = std::task::Waker::from(std::sync::Arc::clone(&this.wake));
            let mut task_cx = std::task::Context::from_waker(&waker);
            let result = this
                .future
                .as_mut()
                .expect("caller-context future polled after completion")
                .as_mut()
                .poll(&mut task_cx);
            if result.is_ready() {
                // Release the actual user future before restoring the host,
                // even when it completed in a more restricted resumed poll.
                this.wake.replace(None);
                drop(this.future.take());
            }
            result
        })
    }
}

impl<F: Future> Drop for CallerContextFuture<F> {
    fn drop(&mut self) {
        let future = self.future.take();
        with_caller_context(&self.caller, || {
            self.wake.replace(None);
            drop(future);
        });
    }
}

/// Drives `future` to completion on the calling thread under the caller's own
/// `cx`, without creating or entering a runtime.
///
/// This is the synchronous bridge for code that already owns a request or
/// connection `Cx` but must return synchronously. Unlike the test-only `block_on`
/// helper, it builds no private runtime: I/O registers on `cx`'s driver, timers read `cx`'s
/// clock, and children spawned through `cx` join `cx`'s region. The caller's
/// runtime is not driven while this thread waits, so the loop re-polls at least
/// every millisecond and readiness that no driver delivers is still observed.
///
/// The active context also limits ambient effects for the entire call,
/// including cleanup. Supplying a broader retained `cx` cannot restore an
/// effect denied by the context from which this bridge was entered.
///
/// The entry is recorded exactly as the test-only `block_on` records its own, so
/// [`bridge_would_starve_its_driver`] still names a reverse request that could
/// only complete through the thread this bridge occupies.
///
/// # Panics
///
/// Panics on a nested bridge on the same thread.
pub fn poll_on_cx<F: Future>(cx: &asupersync::Cx, future: F) -> F::Output {
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};

    struct ThreadWake(std::thread::Thread);

    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    // Record the position before installing `cx`, which would otherwise make
    // a bridge entered from a bare thread look like one entered from a task.
    let _entry = BridgeEntry::enter();
    with_caller_context(cx, || {
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut task_cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut task_cx) {
                return output;
            }
            std::thread::park_timeout(std::time::Duration::from_millis(1));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{ProcessGenerationGuard, block_on};

    #[test]
    fn block_on_runs_async_blocks() {
        let out = block_on(async { 1 + 1 });
        assert_eq!(out, 2);
    }

    #[test]
    fn block_on_can_be_called_multiple_times() {
        let a = block_on(async { "a" });
        let b = block_on(async { "b" });
        assert_eq!(a, "a");
        assert_eq!(b, "b");
    }

    #[test]
    fn block_on_installs_guard_before_polling() {
        const CHILD: &str = "FASTMCP_TEST_BRIDGE_FIRST_ENTRY";
        // The global guard cannot be uninstalled. Run only this test in a
        // fresh process to prove initialization order independently of the
        // parallel test harness and all other guard users.
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::tests::block_on_installs_guard_before_polling",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "fresh-process bridge test failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        assert!(ProcessGenerationGuard::installed().is_none());
        let generation = block_on(async {
            let guard = ProcessGenerationGuard::installed()
                .expect("the guard must exist before user code is polled");
            guard.verify_current().unwrap();
            guard.generation()
        });
        assert_eq!(generation.pid(), std::process::id());
        assert_eq!(
            ProcessGenerationGuard::install().unwrap().generation(),
            generation
        );
    }

    #[test]
    fn nested_bridge_is_rejected_without_poisoning_outer_entry() {
        block_on(async {
            for _ in 0..2 {
                let error = std::panic::catch_unwind(|| block_on(async { 1 }));
                assert!(error.is_err(), "each nested entry must be rejected");
            }
        });
        assert_eq!(block_on(async { 7 }), 7);
    }

    #[test]
    fn poll_on_cx_drives_under_the_callers_cx_and_restores_the_thread() {
        use asupersync::Cx;

        let cx = Cx::for_testing();
        assert!(Cx::current().is_none());
        let driven = super::poll_on_cx(&cx, async {
            asupersync::runtime::yield_now().await;
            Cx::current().is_some()
        });
        assert!(
            driven,
            "the future is polled with the caller's cx installed"
        );
        assert!(
            Cx::current().is_none(),
            "the thread's previous cx is restored"
        );
        assert_eq!(super::poll_on_cx(&cx, async { 5 }), 5);
    }

    fn effects(cx: &asupersync::Cx) -> [bool; 5] {
        let capabilities = cx.capabilities();
        [
            capabilities.spawn,
            capabilities.time,
            capabilities.entropy,
            capabilities.io,
            capabilities.remote,
        ]
    }

    fn effect_masks() -> [super::CapMask; 7] {
        use super::{CapMask, CapSet, CapSetRuntimeMask};

        [
            CapMask::all(),
            CapSet::<false, true, true, true, true>::MASK,
            CapSet::<true, false, true, true, true>::MASK,
            CapSet::<true, true, false, true, true>::MASK,
            CapSet::<true, true, true, false, true>::MASK,
            CapSet::<true, true, true, true, false>::MASK,
            CapMask::none(),
        ]
    }

    #[test]
    fn poll_on_cx_intersects_retained_and_ambient_effects_across_pending() {
        use asupersync::Cx;
        use std::future::poll_fn;
        use std::task::Poll;

        for caller_mask in effect_masks() {
            for host_mask in effect_masks() {
                let caller = Cx::for_request_with_budget(asupersync::Budget::new());
                let retained = {
                    let _current = Cx::set_current(Some(caller.clone()));
                    let _restriction = Cx::push_restriction(caller_mask);
                    Cx::current().unwrap()
                };
                let host = Cx::for_request_with_budget(asupersync::Budget::new());
                assert_ne!(caller.task_id(), host.task_id());
                let _host = Cx::set_current(Some(host.clone()));
                let _host_restriction = Cx::push_restriction(host_mask);
                let host_effects = effects(&Cx::current().unwrap());
                let caller_effects = effects(&retained);
                let expected: [bool; 5] =
                    std::array::from_fn(|i| host_effects[i] && caller_effects[i]);
                let mut polls = 0;
                let result = super::poll_on_cx(
                    &retained,
                    poll_fn(|task| {
                        let current = Cx::current().unwrap();
                        assert_eq!(effects(&current), expected);
                        assert_eq!(current.task_id(), caller.task_id());
                        assert_eq!(current.region_id(), caller.region_id());
                        polls += 1;
                        if polls == 1 {
                            task.waker().wake_by_ref();
                            Poll::Pending
                        } else {
                            current.set_cancel_requested(true);
                            Poll::Ready(37)
                        }
                    }),
                );
                assert_eq!(result, 37);
                assert_eq!(polls, 2);
                assert!(caller.is_cancel_requested());
                assert!(!host.is_cancel_requested());
                let restored = Cx::current().unwrap();
                assert_eq!(restored.task_id(), host.task_id());
                assert_eq!(effects(&restored), host_effects);
            }
        }
        assert!(Cx::current().is_none());
    }

    #[test]
    fn poll_on_cx_keeps_the_ambient_ceiling_during_panic_cleanup() {
        use asupersync::Cx;
        use std::cell::Cell;
        use std::rc::Rc;

        struct ObserveDrop(Rc<Cell<Option<[bool; 5]>>>);
        impl Drop for ObserveDrop {
            fn drop(&mut self) {
                self.0.set(Cx::current().as_ref().map(effects));
            }
        }

        let caller = Cx::for_testing();
        let host = Cx::for_testing();
        let _host = Cx::set_current(Some(host));
        let restriction = Cx::push_restriction(super::CapMask::none());
        let observed = Rc::new(Cell::new(None));
        let probe = ObserveDrop(Rc::clone(&observed));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::poll_on_cx(&caller, async move {
                let _probe = probe;
                panic!("restricted bridge panic");
            });
        }));
        assert!(result.is_err());
        assert_eq!(observed.get(), Some([false; 5]));
        assert_eq!(effects(&Cx::current().unwrap()), [false; 5]);
        assert_eq!(super::poll_on_cx(&caller, async { 41 }), 41);
        drop(restriction);
        assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
    }

    #[test]
    fn caller_context_future_retains_authority_and_scopes_completion_cleanup() {
        use asupersync::Cx;
        use std::cell::Cell;
        use std::future::{Future, poll_fn};
        use std::rc::Rc;
        use std::task::{Context, Poll, Waker};

        struct ObserveDrop(Rc<Cell<Option<[bool; 5]>>>);
        impl Drop for ObserveDrop {
            fn drop(&mut self) {
                self.0.set(Cx::current().as_ref().map(effects));
            }
        }

        for admitted_mask in effect_masks() {
            for resumed_mask in effect_masks() {
                let caller = Cx::for_request_with_budget(asupersync::Budget::new());
                let host = Cx::for_request_with_budget(asupersync::Budget::new());
                let _host = Cx::set_current(Some(host.clone()));
                let admission = Cx::push_restriction(admitted_mask);
                let admitted = effects(&Cx::current().unwrap());
                let dropped = Rc::new(Cell::new(None));
                let probe = ObserveDrop(Rc::clone(&dropped));
                let mut polls = 0;
                let mut future = Box::pin(super::CallerContextFuture::new(
                    &caller,
                    poll_fn(move |_| {
                        let _keep_until_future_drop = &probe;
                        let current = Cx::current().unwrap();
                        polls += 1;
                        if polls == 1 {
                            assert_eq!(effects(&current), admitted);
                            Poll::Pending
                        } else {
                            Poll::Ready((effects(&current), current.task_id()))
                        }
                    }),
                ));
                drop(admission);
                let depth = Cx::restriction_depth();
                let mut task = Context::from_waker(Waker::noop());
                assert!(future.as_mut().poll(&mut task).is_pending());
                assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
                assert_eq!(Cx::restriction_depth(), depth);

                let restriction = Cx::push_restriction(resumed_mask);
                let resumed = effects(&Cx::current().unwrap());
                let expected = std::array::from_fn(|i| admitted[i] && resumed[i]);
                assert_eq!(
                    future.as_mut().poll(&mut task),
                    Poll::Ready((expected, caller.task_id()))
                );
                assert_eq!(dropped.get(), Some(expected));
                assert_eq!(Cx::current().unwrap().task_id(), host.task_id());
                drop(restriction);
                drop(future);
                assert_eq!(dropped.get(), Some(expected), "cleanup occurs exactly once");
                assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
                assert_eq!(Cx::restriction_depth(), depth);
            }
        }
    }

    #[test]
    fn caller_context_future_abandonment_and_panic_cannot_restore_denied_effects() {
        use asupersync::Cx;
        use std::cell::Cell;
        use std::future::{Future, poll_fn};
        use std::rc::Rc;
        use std::task::{Context, Poll, Waker};

        struct ObserveDrop(Rc<Cell<Option<[bool; 5]>>>);
        impl Drop for ObserveDrop {
            fn drop(&mut self) {
                self.0.set(Cx::current().as_ref().map(effects));
            }
        }

        for panic_on_poll in [false, true] {
            let caller = Cx::for_testing();
            let _host = Cx::set_current(Some(Cx::for_testing()));
            let admission = Cx::push_restriction(super::CapMask::none());
            let dropped = Rc::new(Cell::new(None));
            let probe = ObserveDrop(Rc::clone(&dropped));
            let mut future = Box::pin(super::CallerContextFuture::new(
                &caller,
                poll_fn(move |_| {
                    let _keep_until_future_drop = &probe;
                    assert_eq!(effects(&Cx::current().unwrap()), [false; 5]);
                    assert!(!panic_on_poll, "poll panic probe");
                    Poll::<()>::Pending
                }),
            ));
            drop(admission);
            let depth = Cx::restriction_depth();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut task = Context::from_waker(Waker::noop());
                assert!(future.as_mut().poll(&mut task).is_pending());
            }));
            assert_eq!(result.is_err(), panic_on_poll);
            assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
            assert_eq!(Cx::restriction_depth(), depth);
            assert_eq!(dropped.get(), None);
            drop(future);
            assert_eq!(dropped.get(), Some([false; 5]));
            assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
            assert_eq!(Cx::restriction_depth(), depth);
        }
    }

    #[test]
    fn caller_context_future_latches_restrictions_from_a_resumed_pending_poll() {
        use asupersync::Cx;
        use std::cell::Cell;
        use std::future::{Future, poll_fn};
        use std::rc::Rc;
        use std::task::{Context, Poll, Waker};

        struct ObserveDrop(Rc<Cell<Option<[bool; 5]>>>);
        impl Drop for ObserveDrop {
            fn drop(&mut self) {
                self.0.set(Cx::current().as_ref().map(effects));
            }
        }

        for resume_again in [false, true] {
            let caller = Cx::for_testing();
            let _host = Cx::set_current(Some(Cx::for_testing()));
            let observed = Rc::new(Cell::new(None));
            let dropped = Rc::new(Cell::new(None));
            let probe = ObserveDrop(Rc::clone(&dropped));
            let polled = Rc::clone(&observed);
            let mut future = Box::pin(super::CallerContextFuture::new(
                &caller,
                poll_fn(move |_| {
                    let _keep_until_future_drop = &probe;
                    polled.set(Cx::current().as_ref().map(effects));
                    Poll::<()>::Pending
                }),
            ));
            let mut task = Context::from_waker(Waker::noop());
            assert!(future.as_mut().poll(&mut task).is_pending());
            assert_eq!(observed.get(), Some([true; 5]));
            let restriction = Cx::push_restriction(super::CapMask::none());
            assert!(future.as_mut().poll(&mut task).is_pending());
            assert_eq!(observed.get(), Some([false; 5]));
            drop(restriction);
            if resume_again {
                assert!(future.as_mut().poll(&mut task).is_pending());
                assert_eq!(observed.get(), Some([false; 5]));
            }
            drop(future);
            assert_eq!(dropped.get(), Some([false; 5]));
            assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
            assert_eq!(
                effects(&caller),
                [true; 5],
                "the caller itself is not mutated"
            );
        }
    }

    #[test]
    fn caller_context_future_revokes_retained_wakers_on_completion_and_abandonment() {
        use asupersync::Cx;
        use std::cell::{Cell, RefCell};
        use std::future::{Future, poll_fn};
        use std::rc::Rc;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        for complete in [false, true] {
            let caller = Cx::for_testing();
            let _host = Cx::set_current(Some(Cx::for_testing()));
            let retained = Rc::new(RefCell::new(Vec::new()));
            let registrations = Rc::clone(&retained);
            let ready = Rc::new(Cell::new(false));
            let completion = Rc::clone(&ready);
            let mut future = Box::pin(super::CallerContextFuture::new(
                &caller,
                poll_fn(move |task| {
                    // Model a timer driver that lazily retains cancelled
                    // registrations after the future itself is destroyed.
                    registrations.borrow_mut().push(task.waker().clone());
                    if completion.get() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }),
            ));
            let counter = Arc::new(CountWake(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            assert!(future.as_mut().poll(&mut task).is_pending());
            retained.borrow()[0].wake_by_ref();
            assert_eq!(counter.0.load(Ordering::SeqCst), 1);
            if complete {
                ready.set(true);
                assert!(future.as_mut().poll(&mut task).is_ready());
                assert_eq!(
                    Arc::strong_count(&counter),
                    2,
                    "completion retires the caller before the future is dropped"
                );
            }
            drop(future);
            drop(waker);
            assert_eq!(
                Arc::strong_count(&counter),
                1,
                "stale driver entries must not own the caller"
            );
            for stale in retained.borrow().iter() {
                stale.wake_by_ref();
            }
            assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn caller_context_future_replaces_and_retires_wakers_under_the_retained_ceiling() {
        use asupersync::Cx;
        use std::cell::RefCell;
        use std::future::{Future, poll_fn};
        use std::rc::Rc;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll, Wake, Waker};

        struct ObserveWake {
            wakes: Arc<Mutex<Vec<[bool; 5]>>>,
            drops: Arc<Mutex<Vec<[bool; 5]>>>,
        }

        impl Wake for ObserveWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.wakes
                    .lock()
                    .unwrap()
                    .push(effects(&Cx::current().unwrap()));
            }
        }

        impl Drop for ObserveWake {
            fn drop(&mut self) {
                self.drops
                    .lock()
                    .unwrap()
                    .push(effects(&Cx::current().unwrap()));
            }
        }

        let caller = Cx::for_testing();
        let _host = Cx::set_current(Some(Cx::for_testing()));
        let retained = Rc::new(RefCell::new(Vec::new()));
        let registrations = Rc::clone(&retained);
        let mut future = Box::pin(super::CallerContextFuture::new(
            &caller,
            poll_fn(move |task| {
                registrations.borrow_mut().push(task.waker().clone());
                Poll::<()>::Pending
            }),
        ));
        let first_wakes = Arc::new(Mutex::new(Vec::new()));
        let second_wakes = Arc::new(Mutex::new(Vec::new()));
        let drops = Arc::new(Mutex::new(Vec::new()));
        let first = Waker::from(Arc::new(ObserveWake {
            wakes: Arc::clone(&first_wakes),
            drops: Arc::clone(&drops),
        }));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&first))
                .is_pending()
        );
        drop(first);
        assert!(drops.lock().unwrap().is_empty());
        let restriction = Cx::push_restriction(super::CapMask::none());
        let second = Waker::from(Arc::new(ObserveWake {
            wakes: Arc::clone(&second_wakes),
            drops: Arc::clone(&drops),
        }));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&second))
                .is_pending()
        );
        drop(restriction);
        assert_eq!(*drops.lock().unwrap(), vec![[false; 5]]);
        // Even a registration retained from the earlier, broader poll wakes
        // only the new caller, under the most recently admitted ceiling.
        retained.borrow()[0].wake_by_ref();
        assert!(first_wakes.lock().unwrap().is_empty());
        assert_eq!(*second_wakes.lock().unwrap(), vec![[false; 5]]);
        drop(second);
        drop(future);
        assert_eq!(*drops.lock().unwrap(), vec![[false; 5], [false; 5]]);
        for stale in retained.borrow().iter() {
            stale.wake_by_ref();
        }
        assert_eq!(*second_wakes.lock().unwrap(), vec![[false; 5]]);
        assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
    }

    #[test]
    fn caller_context_future_in_flight_wake_cleanup_keeps_the_caller_ceiling() {
        use asupersync::Cx;
        use std::cell::RefCell;
        use std::future::{Future, poll_fn};
        use std::rc::Rc;
        use std::sync::{Arc, Mutex, mpsc};
        use std::task::{Context, Poll, Wake, Waker};
        use std::time::Duration;

        struct BlockingWake {
            started: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
            drops: Arc<Mutex<Vec<[bool; 5]>>>,
        }

        impl Wake for BlockingWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                assert_eq!(effects(&Cx::current().unwrap()), [false; 5]);
                self.started.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
        }

        impl Drop for BlockingWake {
            fn drop(&mut self) {
                self.drops
                    .lock()
                    .unwrap()
                    .push(effects(&Cx::current().unwrap()));
            }
        }

        let caller = Cx::for_testing();
        let _host = Cx::set_current(Some(Cx::for_testing()));
        let retained = Rc::new(RefCell::new(None));
        let registration = Rc::clone(&retained);
        let restriction = Cx::push_restriction(super::CapMask::none());
        let mut future = Box::pin(super::CallerContextFuture::new(
            &caller,
            poll_fn(move |task| {
                *registration.borrow_mut() = Some(task.waker().clone());
                Poll::<()>::Pending
            }),
        ));
        drop(restriction);
        let (started, waiting) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let drops = Arc::new(Mutex::new(Vec::new()));
        let waker = Waker::from(Arc::new(BlockingWake {
            started,
            release: Mutex::new(released),
            drops: Arc::clone(&drops),
        }));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(waker);
        let proxy = retained.borrow_mut().take().unwrap();
        let worker = std::thread::spawn(move || proxy.wake());
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        // Revocation must not wait on a foreign wake callback or hold the
        // registration mutex while that callback is running.
        drop(future);
        assert!(drops.lock().unwrap().is_empty());
        release.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(*drops.lock().unwrap(), vec![[false; 5]]);
        assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
    }

    #[test]
    fn blocking_lane_guards_preserve_nested_declarations_in_any_drop_order() {
        let cx = asupersync::Cx::for_testing();
        let _current = asupersync::Cx::set_current(Some(cx.clone()));
        let starves = || super::poll_on_cx(&cx, async { super::bridge_would_starve_its_driver() });

        assert!(!super::in_blocking_lane());
        assert!(starves());
        for outer_first in [false, true] {
            let outer = super::enter_blocking_lane();
            assert!(super::in_blocking_lane());
            let inner = super::enter_blocking_lane();
            assert!(super::in_blocking_lane());
            assert!(!starves());
            if outer_first {
                drop(outer);
                assert!(super::in_blocking_lane());
                assert!(!starves());
                drop(inner);
            } else {
                drop(inner);
                assert!(super::in_blocking_lane());
                assert!(!starves());
                drop(outer);
            }
            assert!(!super::in_blocking_lane());
            assert!(starves(), "the final guard releases the declaration");
        }
        let panic = std::panic::catch_unwind(|| {
            let _lane = super::enter_blocking_lane();
            assert!(super::in_blocking_lane());
            panic!("blocking lane panic");
        });
        assert!(panic.is_err());
        assert!(!super::in_blocking_lane());
        assert!(starves(), "unwinding releases the declaration");
    }

    #[test]
    fn poll_on_cx_entered_from_a_task_names_the_starved_driver() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let starved = runtime.block_on(async {
            let cx = asupersync::Cx::current().expect("a runtime task has a cx");
            super::poll_on_cx(&cx, async { super::bridge_would_starve_its_driver() })
        });
        assert!(starved, "a bridge that occupies its task's driver says so");
    }

    #[test]
    fn poll_on_cx_entered_from_a_bare_thread_starves_no_driver() {
        let cx = asupersync::Cx::for_testing();
        let starved = super::poll_on_cx(&cx, async { super::bridge_would_starve_its_driver() });
        assert!(!starved, "a bare thread occupies no task's driver");
    }

    #[test]
    fn poll_on_cx_nested_in_a_bridge_is_rejected() {
        block_on(async {
            let cx = asupersync::Cx::for_testing();
            let nested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                super::poll_on_cx(&cx, async { 1 })
            }));
            assert!(nested.is_err(), "a second bridge on the thread is rejected");
        });
        let cx = asupersync::Cx::for_testing();
        assert_eq!(super::poll_on_cx(&cx, async { 3 }), 3);
    }

    #[test]
    fn bridge_entry_is_released_when_the_future_panics() {
        let error = std::panic::catch_unwind(|| {
            block_on(async { panic!("bridge test panic") });
        });
        assert!(error.is_err());
        assert_eq!(block_on(async { 11 }), 11);
    }

    #[test]
    fn guard_install_is_idempotent_across_threads() {
        let expected = ProcessGenerationGuard::install().unwrap().generation();
        let installers: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    let guard = ProcessGenerationGuard::install().unwrap();
                    guard.verify_current().unwrap();
                    guard.generation()
                })
            })
            .collect();
        for installer in installers {
            assert_eq!(installer.join().unwrap(), expected);
        }
    }
}
