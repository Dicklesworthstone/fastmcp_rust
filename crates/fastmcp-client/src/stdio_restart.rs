//! Explicit, bounded recovery of an owned stdio subprocess.
//!
//! Recovery replaces a settled connection and negotiates its original protocol
//! policy again. Auto probes and their fresh legacy fallbacks share the same
//! recovery limits. Explicitly configured modern catalog subscriptions are
//! re-established on modern replacements with fresh IDs and a visible gap.
//! It never repeats an application RPC or transfers a request handle between
//! generations. Applications must reconcile effects before choosing to reissue.

use std::collections::VecDeque;
use std::fmt;
use std::future::{Future, poll_fn};
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};

use asupersync::Cx;
use fastmcp_core::runtime::{CallerContextFuture, with_caller_context};
use fastmcp_core::{McpError, McpErrorCode, McpRequestCancellation, McpResult};
use fastmcp_protocol::RequestId;
use serde::{Deserialize, Serialize};

use crate::execution::SubscriptionLifetime;
use crate::{
    Client, ClientBuilder, ProtocolEra, ProtocolPolicy, StdioSubscriptionEvent,
    SubscriptionListenRequest, SubscriptionTimeoutPolicy, is_cleanup_unverified,
};

const MAX_ATTEMPTS: u32 = 8;
const MAX_WINDOW: Duration = Duration::from_secs(300);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const CANCEL_SLICE: Duration = Duration::from_millis(25);

/// Validated finite restart limits for one supervised connection.
///
/// At most `max_attempts` replacement processes may be started in any `window`.
/// Each Auto probe and its fresh legacy fallback consumes a separate attempt.
/// One recovery incident also has that elapsed deadline; cancelling or dropping
/// recovery does not reset it. An optional total attempt limit also bounds all
/// replacements across this owner's lifetime, even after a rolling window
/// expires. Exhausting any bound opens this owner's circuit permanently. A new
/// owner requires a new explicit connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StdioRestartPolicy {
    max_attempts: u32,
    window: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
    total_attempt_limit: Option<u64>,
}

impl StdioRestartPolicy {
    /// Admits 1–8 attempts, a positive window of at most five minutes, and
    /// positive backoff bounds of at most thirty seconds inside that window.
    pub fn new(
        max_attempts: u32,
        window: Duration,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> McpResult<Self> {
        if !(1..=MAX_ATTEMPTS).contains(&max_attempts)
            || window.is_zero()
            || window > MAX_WINDOW
            || initial_backoff.is_zero()
            || initial_backoff > max_backoff
            || max_backoff > MAX_BACKOFF
            || max_backoff > window
        {
            return Err(McpError::invalid_params(
                "Stdio restart requires 1–8 attempts, a positive window up to 300s, and 0 < initial backoff <= maximum backoff <= min(30s, window)",
            ));
        }
        Ok(Self {
            max_attempts,
            window,
            initial_backoff,
            max_backoff,
            total_attempt_limit: None,
        })
    }

    /// Also bounds replacement spawn attempts across the owner's entire life.
    ///
    /// The limit must be positive. Successful discovery, elapsed rolling
    /// windows, cancellation, and dropped recovery futures never refund an
    /// attempt. The initial connection does not count as a replacement.
    pub fn with_total_attempt_limit(mut self, maximum: u64) -> McpResult<Self> {
        if maximum == 0 {
            return Err(McpError::invalid_params(
                "Stdio total restart attempt limit must be positive",
            ));
        }
        self.total_attempt_limit = Some(maximum);
        Ok(self)
    }

    #[must_use]
    pub const fn max_attempts(self) -> u32 {
        self.max_attempts
    }

    #[must_use]
    pub const fn window(self) -> Duration {
        self.window
    }

    #[must_use]
    pub const fn initial_backoff(self) -> Duration {
        self.initial_backoff
    }

    #[must_use]
    pub const fn max_backoff(self) -> Duration {
        self.max_backoff
    }

    #[must_use]
    pub const fn total_attempt_limit(self) -> Option<u64> {
        self.total_attempt_limit
    }
}

impl Default for StdioRestartPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            window: Duration::from_secs(60),
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(5),
            total_attempt_limit: None,
        }
    }
}

/// OS exit evidence obtained before FastMCP signals or reaps for cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdioProcessExit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

impl From<ExitStatus> for StdioProcessExit {
    fn from(status: ExitStatus) -> Self {
        Self {
            code: status.code(),
            signal: status.signal(),
        }
    }
}

/// An interrupted request's outcome is unknown and explicit reissue is required.
///
/// The server may have committed effects before the connection was lost. This evidence never
/// authorizes replay. It is attached to the terminal error delivered to every
/// outstanding request on the failed generation, including cloned executors.
/// An absent `process_exit` explicitly means natural exit has not been proven;
/// connection loss alone cannot authorize process recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdioInterruptedRequest {
    pub generation: u64,
    /// Natural exit proof, when the connection owner observed it before cleanup.
    /// A send failure reaches pending handles before that OS probe, so those
    /// handles carry `None`. Missing proof never authorizes a replacement.
    pub process_exit: Option<StdioProcessExit>,
}

impl StdioInterruptedRequest {
    /// Reads local diagnostic data from a returned error. This is informational:
    /// peer errors can carry arbitrary data, so recovery uses private OS evidence
    /// rather than accepting this value as authority.
    #[must_use]
    pub fn from_error(error: &McpError) -> Option<Self> {
        let data = error.data.as_ref()?;
        let interruption = data
            .get("stdioInterruption")
            .or_else(|| data.get("operation")?.get("data")?.get("stdioInterruption"))?;
        if interruption.get("kind")?.as_str()? != "reissue_required"
            || interruption.get("outcome")?.as_str()? != "unknown"
        {
            return None;
        }
        serde_json::from_value(interruption.get("evidence")?.clone()).ok()
    }

    pub(super) fn into_error(self) -> McpError {
        McpError::with_data(
            McpErrorCode::InternalError,
            "Stdio connection lost; request outcome is unknown and explicit reissue is required",
            serde_json::json!({"stdioInterruption": {
                "kind": "reissue_required", "outcome": "unknown", "evidence": self,
            }}),
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum StdioRestartObservation {
    Active(u64),
    Exited {
        generation: u64,
        exit: StdioProcessExit,
    },
    /// Replacement discovery has no published process generation yet.
    Provisional,
    /// Proof survives the handshake's own close so its owner can decide whether
    /// a further attempt is admissible under the original recovery incident.
    ProvisionalExited {
        exit: StdioProcessExit,
    },
    Refused,
}

/// A local transport classification retained before terminal send fanout. Peer
/// error data never constructs this value, and it is not itself exit evidence.
#[derive(Clone, Copy, Debug)]
pub(crate) enum StdioDisconnectKind {
    Closed,
    BrokenPipe,
    ConnectionReset,
    UnexpectedEof,
}

impl StdioDisconnectKind {
    pub(crate) fn from_transport(error: &fastmcp_transport::TransportError) -> Option<Self> {
        use fastmcp_transport::TransportError;
        match error {
            TransportError::Closed => Some(Self::Closed),
            TransportError::Io(error) => match error.kind() {
                std::io::ErrorKind::BrokenPipe => Some(Self::BrokenPipe),
                std::io::ErrorKind::ConnectionReset => Some(Self::ConnectionReset),
                std::io::ErrorKind::UnexpectedEof => Some(Self::UnexpectedEof),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StdioSendDisconnect {
    pub(crate) generation: u64,
    pub(crate) kind: StdioDisconnectKind,
}

/// A configured listener was acknowledged on a replacement connection.
///
/// Events between these two IDs may have been lost. Applications must refresh
/// the affected catalogs/resources; this is not a replay or continuity receipt.
/// The old ID remains terminal. The replacement's acknowledgement is still the
/// first event returned by [`SupervisedStdioClient::next_subscription_event_with_cx`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StdioSubscriptionRecovery {
    pub previous_subscription_id: RequestId,
    pub subscription_id: RequestId,
}

/// Emitted only after a new subprocess completes fresh protocol selection and
/// any restorable modern catalog listener receives a valid acknowledgement.
/// All handles and subscriptions from `previous_generation` remain terminal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StdioRecovery {
    pub previous_generation: u64,
    pub generation: u64,
    pub process_exit: StdioProcessExit,
    pub attempts: u32,
    pub previous_protocol_era: ProtocolEra,
    pub protocol_era: ProtocolEra,
    /// A fresh listener, with an explicit gap requiring application resync.
    pub catalog_subscription: Option<StdioSubscriptionRecovery>,
    /// A formerly live modern listener that cannot be reissued because Auto
    /// selected exact-2024 on this replacement. Its original ID stays terminal;
    /// the caller must choose a legacy resource subscription or refresh path.
    /// Cancelled or expired listeners are not reported as unavailable.
    pub unavailable_catalog_subscription: Option<RequestId>,
}

impl StdioRecovery {
    /// Returns the restored catalog listener recovery record when a configured
    /// subscription was re-established on the replacement subprocess.
    #[must_use]
    pub const fn catalog_subscription(&self) -> Option<&StdioSubscriptionRecovery> {
        self.catalog_subscription.as_ref()
    }
}

/// A bounded supervision failure. No variant promises that an RPC had no effect.
#[derive(Clone, Debug)]
pub enum StdioRestartError {
    Configuration(McpError),
    Connection(McpError),
    Cleanup(McpError),
    /// A configured subscription could not be opened or restored.
    Subscription(McpError),
    /// Caller or request-local cancellation won; the same owner retains limits.
    Cancelled,
    /// No admissible natural exit was observed at the terminal I/O boundary.
    NotRestartable,
    /// Replacement discovery is pending; finish recovery before issuing work.
    RecoveryInProgress,
    AttemptsExhausted,
    WindowExpired,
    /// The supplied/ambient context denies an effect or has no timer driver.
    CallerUnavailable,
    Closed,
}

impl fmt::Display for StdioRestartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(error) => write!(
                formatter,
                "Invalid stdio supervision configuration: {error}"
            ),
            Self::Connection(error) => write!(formatter, "Stdio replacement failed: {error}"),
            Self::Cleanup(error) => write!(formatter, "Stdio cleanup did not settle: {error}"),
            Self::Subscription(error) => {
                write!(formatter, "Supervised stdio subscription failed: {error}")
            }
            Self::Cancelled => formatter.write_str("Stdio recovery cancelled"),
            Self::NotRestartable => {
                formatter.write_str("Stdio failure is not an admissible subprocess exit")
            }
            Self::RecoveryInProgress => {
                formatter.write_str("Stdio recovery must finish before issuing requests")
            }
            Self::AttemptsExhausted => formatter.write_str("Stdio restart attempt limit exhausted"),
            Self::WindowExpired => formatter.write_str("Stdio restart window expired"),
            Self::CallerUnavailable => formatter.write_str(
                "Stdio supervision requires caller-owned spawn, I/O, time and timer capabilities",
            ),
            Self::Closed => formatter.write_str("Supervised stdio connection is closed"),
        }
    }
}

impl std::error::Error for StdioRestartError {}

#[derive(Clone, Copy, Debug)]
enum RecoveryPhase {
    Settling,
    Waiting {
        until: Instant,
    },
    Initializing,
    /// An eligible Auto signal is retained before cleanup's first suspension.
    /// No legacy process may be spawned until that probe is fully settled.
    FallingBack,
    Restoring,
}

#[derive(Debug)]
struct RecoveryIncident {
    previous_generation: u64,
    previous_protocol_era: ProtocolEra,
    exit: StdioProcessExit,
    deadline: Instant,
    attempts: u32,
    phase: RecoveryPhase,
    acknowledgement_deadline: Option<Instant>,
}

#[derive(Debug)]
struct ConfiguredCatalogSubscription {
    request: SubscriptionListenRequest,
    timeout_policy: SubscriptionTimeoutPolicy,
    request_id: RequestId,
    lifetime: SubscriptionLifetime,
}

/// A caller-owned Unix subprocess connection with explicit crash recovery.
///
/// Configure [`ClientBuilder`] with a stdio protocol plan, then use
/// [`Self::client_mut`] for ordinary operations. After a naturally observed
/// child exit interrupts an operation, [`Self::recover`] settles the old scope,
/// waits with bounded exponential jitter, spawns from frozen configuration and
/// performs fresh selection under the original policy. `Auto` repeats isolated
/// modern discovery and only its eligible fallback starts a fresh legacy child;
/// `LegacyOnly` sends initialize first. It never retries the interrupted operation.
///
/// Command resolution, cwd and the complete Unicode environment are frozen at
/// construction. This freezes configuration, not executable file contents.
/// The owner retains its replacement client and counters if a recovery future
/// is cancelled or dropped. Explicitly close it to report cleanup failures.
/// [`Self::open_subscriptions_listener`] opts one catalog/resource listener into
/// recovery. Recovery acknowledges a fresh listener before publishing the new
/// generation and reports the observation gap. A legacy replacement retires a
/// modern listener and reports it in [`StdioRecovery::unavailable_catalog_subscription`].
/// Legacy resource subscriptions and Tasks listeners are not automatically reissued.
///
/// ```no_run
/// use fastmcp_client::{
///     ClientBuilder, ClientProtocolPlan, ProtocolPolicy, StdioInterruptedRequest,
///     StdioRestartPolicy,
/// };
/// use fastmcp_core::McpRequestCancellation;
///
/// # async fn example(cx: &asupersync::Cx) -> Result<(), Box<dyn std::error::Error>> {
/// let mut server = ClientBuilder::new()
///     .protocol_plan(ClientProtocolPlan::stdio(ProtocolPolicy::ModernOnly))
///     .connect_supervised_stdio_with_cx(
///         cx, "/path/to/mcp-server", &[], StdioRestartPolicy::default(),
///     ).await?;
/// let cancellation = McpRequestCancellation::new();
/// let result = server.client_mut()?.request_core_with_cx(
///     cx, &cancellation, "tools/list", serde_json::json!({}),
/// ).await;
/// if let Err(error) = result {
///     if StdioInterruptedRequest::from_error(&error).is_some() {
///         let fresh = server.recover(cx, &cancellation).await?;
///         assert!(fresh.generation > fresh.previous_generation);
///         // Reconcile any uncertain effects before explicitly issuing new work.
///     }
/// }
/// server.close_with_cx(cx).await?;
/// # Ok(())
/// # }
/// ```
pub struct SupervisedStdioClient {
    builder: ClientBuilder,
    command: String,
    args: Vec<String>,
    policy: StdioRestartPolicy,
    client: Client,
    generation: u64,
    attempts: VecDeque<Instant>,
    total_attempts: u64,
    jitter_seed: u64,
    jitter_counter: u64,
    /// Every replacement, including its discovery, starts above IDs allocated
    /// by any previous attempt. Failed and dropped attempts consume IDs too.
    request_id_floor: u64,
    catalog_subscription: Option<ConfiguredCatalogSubscription>,
    recovery: Option<RecoveryIncident>,
    circuit: Option<StdioRestartError>,
    closed: bool,
}

impl fmt::Debug for SupervisedStdioClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SupervisedStdioClient")
            .field("policy", &self.policy)
            .field("generation", &self.generation)
            .field("restart_attempts", &self.total_attempts)
            .field("recovery", &self.recovery)
            .field("circuit_open", &self.circuit.is_some())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl SupervisedStdioClient {
    /// Connects one eagerly initialized generation. Initial startup permits one
    /// selected-policy attempt, including Auto's single eligible fresh fallback,
    /// within the initial elapsed window. Replacement attempt accounting starts
    /// only after an observed connection loss.
    pub async fn connect(
        cx: &Cx,
        builder: ClientBuilder,
        command: &str,
        args: &[&str],
        policy: StdioRestartPolicy,
    ) -> Result<Self, StdioRestartError> {
        CallerContextFuture::new(cx, async move {
            let caller = admit_caller(cx, None)?;
            if !caller.capabilities().entropy {
                return Err(StdioRestartError::CallerUnavailable);
            }
            validate_arguments(&builder, command, args)
                .map_err(StdioRestartError::Configuration)?;
            let (builder, command) = builder
                .freeze_stdio_restart(command)
                .map_err(StdioRestartError::Configuration)?;
            let random = fastmcp_core::draw_security_identifier().map_err(|_| {
                StdioRestartError::Configuration(McpError::internal_error(
                    "Stdio restart entropy unavailable",
                ))
            })?;
            let mut seed = [0u8; 8];
            seed.copy_from_slice(&random.as_bytes()[..8]);
            let deadline = bounded_deadline(&caller, policy.window);
            let client = builder
                .spawn_supervised_stdio(&caller, &command, args, deadline, false)
                .map_err(StdioRestartError::Connection)?;
            let mut owner = Self {
                builder,
                command,
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
                policy,
                client,
                generation: 1,
                attempts: VecDeque::new(),
                total_attempts: 0,
                jitter_seed: u64::from_le_bytes(seed),
                jitter_counter: 0,
                request_id_floor: 1,
                catalog_subscription: None,
                recovery: None,
                circuit: None,
                closed: false,
            };
            loop {
                match owner.initialize_candidate(&caller, None, deadline).await {
                    Ok(Some(_)) => {
                        if let Err(error) = owner.client.close_with_cx(&caller).await {
                            return Err(StdioRestartError::Cleanup(error));
                        }
                        if !owner.cleanly_settled() {
                            return Err(StdioRestartError::Cleanup(McpError::internal_error(
                                "Auto stdio probe is not settled",
                            )));
                        }
                        let caller = admit_caller(&caller, None)?;
                        if Instant::now() >= deadline {
                            return Err(StdioRestartError::WindowExpired);
                        }
                        owner.retain_request_id_floor();
                        let fallback = owner
                            .builder
                            .spawn_supervised_stdio(&caller, &owner.command, args, deadline, true)
                            .map_err(StdioRestartError::Connection)?;
                        fallback
                            .next_id
                            .fetch_max(owner.request_id_floor, Ordering::SeqCst);
                        owner.client = fallback;
                    }
                    Ok(None) => break,
                    Err(error) => {
                        return Err(owner
                            .fail_and_close(&caller, StdioRestartError::Connection(error))
                            .await);
                    }
                }
            }
            if caller.checkpoint().is_err() || Instant::now() >= deadline {
                let error = if caller.checkpoint().is_err() {
                    StdioRestartError::Cancelled
                } else {
                    StdioRestartError::WindowExpired
                };
                return Err(owner.fail_and_close(&caller, error).await);
            }
            owner.client.enable_stdio_supervision(1);
            owner.retain_request_id_floor();
            Ok(owner)
        })
        .await
    }

    /// Uses the same exact first-probe classifier as ordinary Auto connect.
    /// A successful selection restores the frozen origin policy; each candidate
    /// otherwise retains its own selected-era plan and callback configuration.
    async fn initialize_candidate(
        &mut self,
        cx: &Cx,
        cancellation: Option<&McpRequestCancellation>,
        deadline: Instant,
    ) -> McpResult<Option<crate::AutoStdioFallbackSignal>> {
        let auto_probe = self.builder.selected_protocol_plan().policy() == ProtocolPolicy::Auto
            && self.client.protocol_policy() == ProtocolPolicy::ModernOnly;
        let selection = if auto_probe {
            self.client
                .initialize_yielding_until(cx, true, cancellation, Some(deadline))
                .await?
        } else {
            self.client
                .ensure_initialized_with_cancellation_until(cx, cancellation, Some(deadline))
                .await?;
            None
        };
        if selection.is_none() {
            self.client
                .set_protocol_plan_after_selection(self.builder.selected_protocol_plan().clone());
        }
        Ok(selection)
    }

    /// Returns the committed generation, starting at one. It changes only after
    /// complete discovery and never wraps or reuses an earlier generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Counts all replacement spawn attempts, including failed or cancelled ones.
    #[must_use]
    pub const fn restart_attempts(&self) -> u64 {
        self.total_attempts
    }

    /// Returns locally recorded natural exit evidence for the current generation.
    ///
    /// This reads the connection owner's OS observation, never peer error data.
    /// It does not probe a process or settle a pending send failure. Closed
    /// owners, open circuits, and an incident already being recovered return
    /// `None`. Evidence permits reporting a connection gap; [`Self::recover`]
    /// still checks cleanup and the remaining restart budget before replacing
    /// the process.
    #[must_use]
    pub fn restartable_exit(&self) -> Option<StdioProcessExit> {
        if self.closed || self.circuit.is_some() || self.recovery.is_some() {
            return None;
        }
        match self.client.stdio_restart_observation {
            Some(StdioRestartObservation::Exited { generation, exit })
                if generation == self.generation =>
            {
                Some(exit)
            }
            _ => None,
        }
    }

    /// Exposes the current client's immutable diagnostics, even after failure.
    #[must_use]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// Borrows the current generation for explicit application requests.
    pub fn client_mut(&mut self) -> Result<&mut Client, StdioRestartError> {
        if self.closed {
            return Err(StdioRestartError::Closed);
        }
        if let Some(error) = &self.circuit {
            return Err(error.clone());
        }
        if self.recovery.is_some() {
            return Err(StdioRestartError::RecoveryInProgress);
        }
        Ok(&mut self.client)
    }

    /// Opens one catalog/resource listener and opts it into process recovery.
    ///
    /// The request and local resource relationships are bounded by the ordinary
    /// subscription admission rules. This commits the initial listen; consume
    /// its acknowledgement through [`Self::next_subscription_event_with_cx`].
    /// Every replacement uses the same requested filter and idle policy,
    /// but negotiates a new accepted subset and reports a gap in [`StdioRecovery`].
    /// The original caller, cancellation token and absolute deadline remain
    /// authoritative, including time spent disconnected or in recovery. An
    /// expired or cancelled listener is never re-established by a fresh caller.
    /// Tasks listeners and application requests are never replayed.
    pub async fn open_subscriptions_listener(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        notifications: impl Into<SubscriptionListenRequest>,
        timeout_policy: SubscriptionTimeoutPolicy,
    ) -> Result<RequestId, StdioRestartError> {
        let request = notifications.into();
        request
            .validate()
            .map_err(StdioRestartError::Configuration)?;
        timeout_policy
            .validate()
            .map_err(StdioRestartError::Configuration)?;
        CallerContextFuture::new(cx, async move {
            self.client_mut()?;
            if cancellation.is_cancel_requested() || cx.checkpoint().is_err() {
                return Err(StdioRestartError::Cancelled);
            }
            let caller =
                with_caller_context(cx, || Cx::current().expect("explicit caller installed"));
            self.client
                .open_subscriptions_listener_with_retained_lifetime(
                    &caller,
                    request.clone(),
                    timeout_policy,
                    Some(cancellation),
                    None,
                )
                .map_err(StdioRestartError::Subscription)?;
            let live = self
                .client
                .live_catalog_subscription
                .as_ref()
                .expect("a successful listen installs its owner");
            let request_id = live.execution.request_id().clone();
            let lifetime = live
                .execution
                .execution
                .subscription_lifetime()
                .expect("a committed listener retains its original lifetime");
            self.catalog_subscription = Some(ConfiguredCatalogSubscription {
                request,
                timeout_policy,
                request_id: request_id.clone(),
                lifetime,
            });
            self.retain_request_id_floor();
            Ok(request_id)
        })
        .await
    }

    /// Observes the configured listener without introducing another reader.
    ///
    /// Dropping this wait preserves its listener. Explicit cancellation or a
    /// validated peer terminal also removes the recovery configuration, so a
    /// later process restart cannot resurrect it. A naturally observed process
    /// exit preserves the configuration for an explicit [`Self::recover`].
    /// Use this adapter to observe the configured listener; a terminal consumed
    /// directly through [`Self::client_mut`] is conservatively not restored.
    pub async fn next_subscription_event_with_cx(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> Result<StdioSubscriptionEvent, StdioRestartError> {
        CallerContextFuture::new(cx, async move {
            self.client_mut()?;
            let owns_listener = self
                .catalog_subscription
                .as_ref()
                .is_some_and(|configured| {
                    self.client
                        .live_catalog_subscription
                        .as_ref()
                        .is_some_and(|live| {
                            configured
                                .request_id
                                .correlates_with(live.execution.request_id())
                        })
                });
            if !owns_listener {
                self.catalog_subscription = None;
                return Err(StdioRestartError::Subscription(McpError::invalid_request(
                    "No supervised catalog subscription is active",
                )));
            }
            let result = loop {
                match self
                    .client
                    .try_next_subscription_event_preserving_connection_loss(cx, cancellation, true)
                {
                    Ok(Some(event)) => break Ok(event),
                    Ok(None) => asupersync::runtime::yield_now().await,
                    Err(error) => break Err(error),
                }
            };
            if cancellation.is_cancel_requested()
                || cx.checkpoint().is_err()
                || matches!(result, Ok(StdioSubscriptionEvent::Terminal))
            {
                self.catalog_subscription = None;
            } else if result.is_err() {
                let naturally_exited = matches!(
                    self.client.stdio_restart_observation,
                    Some(StdioRestartObservation::Exited { generation, .. })
                        if generation == self.generation
                );
                if naturally_exited {
                    self.retain_restartable_catalog_subscription();
                } else {
                    self.catalog_subscription = None;
                }
            }
            result.map_err(StdioRestartError::Subscription)
        })
        .await
    }

    /// Cancels only the configured listener and permanently removes its opt-in.
    ///
    /// A failed wire cancellation still removes the recovery configuration;
    /// its underlying listener/error remains owned by the client for cleanup.
    pub fn cancel_live_catalog_subscription(&mut self, cx: &Cx) -> Result<(), StdioRestartError> {
        self.client_mut()?;
        let Some(configured) = self.catalog_subscription.take() else {
            return Ok(());
        };
        let Some(live) = &self.client.live_catalog_subscription else {
            return Ok(());
        };
        if !configured
            .request_id
            .correlates_with(live.execution.request_id())
        {
            return Err(StdioRestartError::Subscription(McpError::invalid_request(
                "The live catalog subscription is not owned by the supervisor",
            )));
        }
        self.client
            .cancel_live_catalog_subscription(cx)
            .map_err(StdioRestartError::Subscription)
    }

    fn retain_request_id_floor(&mut self) {
        self.request_id_floor = self
            .request_id_floor
            .max(self.client.peek_next_request_id());
    }

    fn retain_restartable_catalog_subscription(&mut self) {
        let restartable = self
            .catalog_subscription
            .as_ref()
            .is_some_and(|configured| {
                !configured.lifetime.is_stopped()
                    && self
                        .client
                        .live_catalog_subscription
                        .as_ref()
                        .is_some_and(|live| {
                            configured
                                .request_id
                                .correlates_with(live.execution.request_id())
                                && live.cancellation_failure.is_none()
                                && live.execution.execution.subscription_can_restart()
                        })
            });
        if !restartable {
            self.catalog_subscription = None;
        }
    }

    /// Retires a stopped opt-in without granting a new subscription lifetime.
    /// A provisional listener already sent before expiry still owns its one
    /// cancellation control; complete that control before publishing recovery.
    fn retire_stopped_catalog_subscription(&mut self, cx: &Cx) -> McpResult<bool> {
        if !self
            .catalog_subscription
            .as_ref()
            .is_some_and(|configured| configured.lifetime.is_stopped())
        {
            return Ok(false);
        }
        if self
            .recovery
            .as_ref()
            .is_some_and(|incident| matches!(incident.phase, RecoveryPhase::Restoring))
        {
            self.client.cancel_live_catalog_subscription(cx)?;
        }
        self.catalog_subscription = None;
        if let Some(incident) = self.recovery.as_mut() {
            incident.acknowledgement_deadline = None;
        }
        Ok(true)
    }

    /// A local listener stop may race the supervisor's preflight check. It
    /// does not make a healthy provisional connection unusable. Peer errors,
    /// failed control writes and cleanup failures retain their terminal path.
    fn retire_local_subscription_stop(&mut self, cx: &Cx, error: &McpError) -> McpResult<bool> {
        let local_stop = error.code == McpErrorCode::RequestCancelled
            || (error.code == McpErrorCode::InternalError
                && error.message == "Request timed out at the absolute deadline"
                && error
                    .data
                    .as_ref()
                    .and_then(|data| data.get("timeoutSource"))
                    .and_then(serde_json::Value::as_str)
                    == Some("absolute"));
        if !local_stop
            || !matches!(
                self.client.stdio_restart_observation,
                Some(StdioRestartObservation::Provisional)
            )
            || self.client.transport_is_closed()
            || self.client.has_pending_cleanup_error()
            || self.client.cleanup_error.is_some()
            || self
                .client
                .multiplexed_executor
                .as_ref()
                .is_none_or(|executor| executor.executor.terminal_error().is_some())
        {
            return Ok(false);
        }
        self.retire_stopped_catalog_subscription(cx)
    }

    /// Recovers only a child exit proven before cleanup began. Protocol errors,
    /// application errors, cancellation, timeouts, explicit shutdown and EOF
    /// from a still-live process cannot authorize a replacement.
    ///
    /// Cancellation is independently request-owned. A later call may resume the
    /// same incident with a fresh cancellation token, within its original bounds.
    pub async fn recover(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> Result<StdioRecovery, StdioRestartError> {
        CallerContextFuture::new(cx, self.recover_inner(cx, cancellation)).await
    }

    async fn recover_inner(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> Result<StdioRecovery, StdioRestartError> {
        if self.closed {
            return Err(StdioRestartError::Closed);
        }
        if let Some(error) = &self.circuit {
            return Err(error.clone());
        }
        if self.recovery.is_none() {
            self.client.settle_supervised_stdio_send_failure();
            let Some(exit) = self.restartable_exit() else {
                return Err(StdioRestartError::NotRestartable);
            };
            let generation = self.generation;
            self.retain_restartable_catalog_subscription();
            self.retain_request_id_floor();
            let now = Instant::now();
            while self
                .attempts
                .front()
                .is_some_and(|attempt| now.duration_since(*attempt) >= self.policy.window)
            {
                self.attempts.pop_front();
            }
            // Create this incident before observing cancellation. Repeatedly
            // cancelling recovery must not manufacture fresh elapsed windows.
            self.recovery = Some(RecoveryIncident {
                previous_generation: generation,
                previous_protocol_era: self
                    .client
                    .selected_protocol_era()
                    .expect("an active supervised generation has selected an era"),
                exit,
                deadline: bounded_deadline(cx, self.policy.window),
                attempts: 0,
                phase: RecoveryPhase::Settling,
                acknowledgement_deadline: None,
            });
        }
        loop {
            self.retain_request_id_floor();
            let phase = self
                .recovery
                .as_ref()
                .expect("recovery incident retained")
                .phase;
            // Settlement runs before cancellation can return. The old client
            // remains owned if an interrupted close needs a later explicit close.
            if matches!(phase, RecoveryPhase::Settling | RecoveryPhase::FallingBack) {
                if let Err(error) = self.client.close_with_cx(cx).await {
                    let error = StdioRestartError::Cleanup(error);
                    self.circuit = Some(error.clone());
                    return Err(error);
                }
                if !self.cleanly_settled() {
                    let error = StdioRestartError::Cleanup(McpError::internal_error(
                        "Previous stdio process is not settled",
                    ));
                    self.circuit = Some(error.clone());
                    return Err(error);
                }
                if matches!(phase, RecoveryPhase::Settling) {
                    self.schedule_backoff();
                }
            }
            if matches!(
                phase,
                RecoveryPhase::Initializing | RecoveryPhase::Restoring
            ) && (cancellation.is_cancel_requested() || cx.checkpoint().is_err())
            {
                // Explicit cancellation settles a retained provisional child.
                // Dropping the future instead leaves that child owned so a
                // later call can resume its single in-flight discovery/listen.
                if let Err(error) = self.client.close_with_cx(cx).await {
                    let error = StdioRestartError::Cleanup(error);
                    self.circuit = Some(error.clone());
                    return Err(error);
                }
                if !self.cleanly_settled() {
                    let error = StdioRestartError::Cleanup(McpError::internal_error(
                        "Cancelled replacement is not settled",
                    ));
                    self.circuit = Some(error.clone());
                    return Err(error);
                }
                self.schedule_backoff();
                return Err(StdioRestartError::Cancelled);
            }
            let caller = admit_caller(cx, Some(cancellation))?;
            match self.retire_stopped_catalog_subscription(&caller) {
                Ok(true) if matches!(phase, RecoveryPhase::Restoring) => {
                    return self.publish_recovery(&caller, cancellation, None).await;
                }
                Ok(_) => {}
                Err(error) => {
                    return Err(self
                        .fail_and_close(&caller, StdioRestartError::Subscription(error))
                        .await);
                }
            }
            let remaining = caller.budget().remaining_time(caller.now());
            let incident = self.recovery.as_mut().expect("recovery incident retained");
            if let Some(remaining) = remaining {
                incident.deadline = incident
                    .deadline
                    .min(Instant::now() + remaining.min(self.policy.window));
            }
            if Instant::now() >= incident.deadline {
                return Err(self
                    .fail_and_close(&caller, StdioRestartError::WindowExpired)
                    .await);
            }
            match incident.phase {
                RecoveryPhase::Settling => unreachable!("settlement advances before admission"),
                phase @ (RecoveryPhase::Waiting { .. } | RecoveryPhase::FallingBack) => {
                    if self.attempts.len() >= self.policy.max_attempts as usize
                        || self.total_attempts == u64::MAX
                        || self
                            .policy
                            .total_attempt_limit
                            .is_some_and(|maximum| self.total_attempts >= maximum)
                    {
                        return Err(self
                            .fail_and_close(&caller, StdioRestartError::AttemptsExhausted)
                            .await);
                    }
                    let legacy_fallback = matches!(phase, RecoveryPhase::FallingBack);
                    let remaining = match phase {
                        RecoveryPhase::Waiting { until } => {
                            until.saturating_duration_since(Instant::now())
                        }
                        _ => Duration::ZERO,
                    };
                    if !remaining.is_zero() {
                        let delay = remaining
                            .min(CANCEL_SLICE)
                            .min(incident.deadline.saturating_duration_since(Instant::now()));
                        wait_slice(&caller, cancellation, delay).await?;
                        continue;
                    }
                    let deadline = incident.deadline;
                    incident.attempts += 1;
                    self.total_attempts += 1;
                    self.attempts.push_back(Instant::now());
                    let args: Vec<&str> = self.args.iter().map(String::as_str).collect();
                    match self.builder.spawn_supervised_stdio(
                        &caller,
                        &self.command,
                        &args,
                        deadline,
                        legacy_fallback,
                    ) {
                        Ok(mut client) => {
                            // Store ownership and phase before the handshake's
                            // first await. Cancellation/drop cannot refund spawn.
                            client.stdio_restart_observation =
                                Some(StdioRestartObservation::Provisional);
                            client
                                .next_id
                                .fetch_max(self.request_id_floor, Ordering::SeqCst);
                            self.client = client;
                            self.recovery
                                .as_mut()
                                .expect("recovery incident retained")
                                .phase = RecoveryPhase::Initializing;
                        }
                        Err(error) if is_cleanup_unverified(&error) => {
                            let error = StdioRestartError::Cleanup(error);
                            self.circuit = Some(error.clone());
                            return Err(error);
                        }
                        Err(_) => {
                            self.schedule_backoff();
                        }
                    }
                }
                RecoveryPhase::Initializing => {
                    let deadline = incident.deadline;
                    match self
                        .initialize_candidate(&caller, Some(cancellation), deadline)
                        .await
                    {
                        Ok(Some(_)) => {
                            // Retain the exact classifier outcome before the
                            // probe cleanup can suspend. Resuming recovery may
                            // finish this cleanup but cannot probe on this PID
                            // again or refund its attempt/deadline.
                            self.recovery
                                .as_mut()
                                .expect("recovery incident retained")
                                .phase = RecoveryPhase::FallingBack;
                            continue;
                        }
                        Ok(None) => {
                            if cancellation.is_cancel_requested() || caller.checkpoint().is_err() {
                                // Do not expose a fully initialized provisional
                                // executor under the previous generation when
                                // cancellation wins publication.
                                if let Err(error) = self.client.close_with_cx(&caller).await {
                                    let error = StdioRestartError::Cleanup(error);
                                    self.circuit = Some(error.clone());
                                    return Err(error);
                                }
                                if !self.cleanly_settled() {
                                    return Err(self
                                        .fail_and_close(
                                            &caller,
                                            StdioRestartError::Cleanup(McpError::internal_error(
                                                "Cancelled replacement is not settled",
                                            )),
                                        )
                                        .await);
                                }
                                self.schedule_backoff();
                                return Err(StdioRestartError::Cancelled);
                            }
                            if Instant::now() >= deadline {
                                return Err(self
                                    .fail_and_close(&caller, StdioRestartError::WindowExpired)
                                    .await);
                            }
                            // Discovery can outlive the original subscription
                            // even when this recovery caller is still live.
                            if let Err(error) = self.retire_stopped_catalog_subscription(&caller) {
                                return Err(self
                                    .fail_and_close(&caller, StdioRestartError::Subscription(error))
                                    .await);
                            }
                            if self.client.selected_protocol_era() != Some(ProtocolEra::Modern2026)
                            {
                                return self.publish_recovery(&caller, cancellation, None).await;
                            }
                            if let Some(configured) = &self.catalog_subscription {
                                if let Err(error) = self
                                    .client
                                    .open_subscriptions_listener_with_retained_lifetime(
                                        &configured.lifetime.caller,
                                        configured.request.clone(),
                                        configured.timeout_policy,
                                        configured.lifetime.request_cancellation.as_ref(),
                                        Some(configured.lifetime.absolute_deadline),
                                    )
                                {
                                    match self.retire_local_subscription_stop(&caller, &error) {
                                        Ok(true) => {
                                            return self
                                                .publish_recovery(&caller, cancellation, None)
                                                .await;
                                        }
                                        Ok(false) => {}
                                        Err(cleanup) => {
                                            return Err(self
                                                .fail_and_close(
                                                    &caller,
                                                    StdioRestartError::Subscription(cleanup),
                                                )
                                                .await);
                                        }
                                    }
                                    return Err(self
                                        .fail_and_close(
                                            &caller,
                                            StdioRestartError::Subscription(error),
                                        )
                                        .await);
                                }
                                let acknowledgement_wait = self
                                    .client
                                    .timeout_policy
                                    .idle_timeout()
                                    .min(self.client.timeout_policy.absolute_timeout());
                                let incident = self
                                    .recovery
                                    .as_mut()
                                    .expect("restoring recovery incident retained");
                                incident.acknowledgement_deadline = Some(
                                    Instant::now()
                                        .checked_add(acknowledgement_wait)
                                        .unwrap_or(incident.deadline)
                                        .min(incident.deadline),
                                );
                                // Publication follows acknowledgement, not just
                                // the write. This phase and the client retain
                                // the one sent request across dropped futures.
                                incident.phase = RecoveryPhase::Restoring;
                                continue;
                            }
                            return self.publish_recovery(&caller, cancellation, None).await;
                        }
                        Err(error) => {
                            let natural_exit = match self.client.stdio_restart_observation {
                                Some(StdioRestartObservation::ProvisionalExited { exit }) => {
                                    Some(exit)
                                }
                                _ => None,
                            };
                            // A cancellation before discovery's first write may
                            // return without its internal terminal cleanup. Own
                            // that close here before considering another spawn.
                            if let Err(cleanup) = self.client.close_with_cx(&caller).await {
                                let error = StdioRestartError::Cleanup(cleanup);
                                self.circuit = Some(error.clone());
                                return Err(error);
                            }
                            if is_cleanup_unverified(&error) || !self.cleanly_settled() {
                                return Err(self
                                    .fail_and_close(&caller, StdioRestartError::Cleanup(error))
                                    .await);
                            }
                            if cancellation.is_cancel_requested() || caller.checkpoint().is_err() {
                                self.schedule_backoff();
                                return Err(StdioRestartError::Cancelled);
                            }
                            if natural_exit.is_some() {
                                // The failed discovery never exposed a usable
                                // generation. Only a pre-cleanup natural exit
                                // admits another attempt in this SAME incident.
                                self.schedule_backoff();
                                continue;
                            }
                            // A fresh peer's protocol/handshake rejection is
                            // terminal, not an invitation to start more peers.
                            return Err(self
                                .fail_and_close(&caller, StdioRestartError::Connection(error))
                                .await);
                        }
                    }
                }
                RecoveryPhase::Restoring => {
                    if incident
                        .acknowledgement_deadline
                        .is_some_and(|deadline| Instant::now() >= deadline)
                    {
                        return Err(self
                            .fail_and_close(
                                &caller,
                                StdioRestartError::Subscription(McpError::internal_error(
                                    "Supervised subscription acknowledgement deadline elapsed",
                                )),
                            )
                            .await);
                    }
                    let event = self
                        .client
                        .try_next_subscription_event(&caller, cancellation);
                    if cancellation.is_cancel_requested() || caller.checkpoint().is_err() {
                        // The top-of-loop cancellation path settles the child
                        // before returning and keeps the original attempt/window.
                        continue;
                    }
                    match event {
                        Ok(Some(StdioSubscriptionEvent::Acknowledged(_))) => {
                            let live = self
                                .client
                                .live_catalog_subscription
                                .as_mut()
                                .expect("an acknowledged listener retains its owner");
                            let subscription_id = live.execution.request_id().clone();
                            // Recovery privately checked this acknowledgement;
                            // its first public delivery still belongs to the
                            // caller's event loop after publication.
                            live.acknowledgement_delivered = false;
                            let previous_subscription_id = self
                                .catalog_subscription
                                .as_ref()
                                .expect("restoration retains its configuration")
                                .request_id
                                .clone();
                            return self
                                .publish_recovery(
                                    &caller,
                                    cancellation,
                                    Some(StdioSubscriptionRecovery {
                                        previous_subscription_id,
                                        subscription_id,
                                    }),
                                )
                                .await;
                        }
                        Ok(None) => asupersync::runtime::yield_now().await,
                        Ok(Some(_)) => {
                            return Err(self
                                .fail_and_close(
                                    &caller,
                                    StdioRestartError::Subscription(McpError::invalid_request(
                                        "Restored subscription ended before acknowledgement",
                                    )),
                                )
                                .await);
                        }
                        Err(error) => {
                            match self.retire_local_subscription_stop(&caller, &error) {
                                Ok(true) => {
                                    return self
                                        .publish_recovery(&caller, cancellation, None)
                                        .await;
                                }
                                Ok(false) => {}
                                Err(cleanup) => {
                                    return Err(self
                                        .fail_and_close(
                                            &caller,
                                            StdioRestartError::Subscription(cleanup),
                                        )
                                        .await);
                                }
                            }
                            // Discovery alone does not publish a replacement.
                            // A natural exit while restoring its listener may
                            // spend another attempt in this same incident, but
                            // only the transport's pre-cleanup OS observation
                            // can authorize it. Protocol errors and a live
                            // child closing stdout remain terminal.
                            let natural_exit = matches!(
                                self.client.stdio_restart_observation,
                                Some(StdioRestartObservation::ProvisionalExited { .. })
                            );
                            if natural_exit {
                                if let Err(cleanup) = self.client.close_with_cx(&caller).await {
                                    let error = StdioRestartError::Cleanup(cleanup);
                                    self.circuit = Some(error.clone());
                                    return Err(error);
                                }
                                if is_cleanup_unverified(&error) || !self.cleanly_settled() {
                                    return Err(self
                                        .fail_and_close(&caller, StdioRestartError::Cleanup(error))
                                        .await);
                                }
                                // Keep the original configured subscription ID
                                // until publication. Retaining the provisional
                                // listener here would erase the opt-in because
                                // it necessarily has a different request ID.
                                self.schedule_backoff();
                                if cancellation.is_cancel_requested()
                                    || caller.checkpoint().is_err()
                                {
                                    return Err(StdioRestartError::Cancelled);
                                }
                                continue;
                            }
                            return Err(self
                                .fail_and_close(&caller, StdioRestartError::Subscription(error))
                                .await);
                        }
                    }
                }
            }
        }
    }

    async fn publish_recovery(
        &mut self,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        mut catalog_subscription: Option<StdioSubscriptionRecovery>,
    ) -> Result<StdioRecovery, StdioRestartError> {
        if cancellation.is_cancel_requested() || cx.checkpoint().is_err() {
            if let Err(error) = self.client.close_with_cx(cx).await {
                let error = StdioRestartError::Cleanup(error);
                self.circuit = Some(error.clone());
                return Err(error);
            }
            if !self.cleanly_settled() {
                return Err(self
                    .fail_and_close(
                        cx,
                        StdioRestartError::Cleanup(McpError::internal_error(
                            "Cancelled replacement is not settled",
                        )),
                    )
                    .await);
            }
            self.schedule_backoff();
            return Err(StdioRestartError::Cancelled);
        }
        if self.catalog_subscription.is_some() {
            match self.retire_stopped_catalog_subscription(cx) {
                Ok(true) => catalog_subscription = None,
                Ok(false) => {}
                Err(error) => {
                    return Err(self
                        .fail_and_close(cx, StdioRestartError::Subscription(error))
                        .await);
                }
            }
        }
        let incident = self
            .recovery
            .as_ref()
            .expect("publication retains recovery incident");
        if Instant::now() >= incident.deadline
            || incident
                .acknowledgement_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(self
                .fail_and_close(cx, StdioRestartError::WindowExpired)
                .await);
        }
        let Some(generation) = self.generation.checked_add(1) else {
            return Err(self
                .fail_and_close(cx, StdioRestartError::AttemptsExhausted)
                .await);
        };
        let protocol_era = self
            .client
            .selected_protocol_era()
            .expect("a completed supervised handshake has selected an era");
        let unavailable_catalog_subscription = if protocol_era == ProtocolEra::Legacy2024 {
            self.catalog_subscription
                .take()
                .map(|configured| configured.request_id)
        } else {
            None
        };
        if let Some(restored) = &catalog_subscription {
            let configured = self
                .catalog_subscription
                .as_mut()
                .expect("restoration retains its configuration");
            configured.request_id = restored.subscription_id.clone();
        }
        self.generation = generation;
        self.client.enable_stdio_supervision(generation);
        self.retain_request_id_floor();
        let incident = self.recovery.take().expect("completed recovery incident");
        Ok(StdioRecovery {
            previous_generation: incident.previous_generation,
            generation,
            process_exit: incident.exit,
            attempts: incident.attempts,
            previous_protocol_era: incident.previous_protocol_era,
            protocol_era,
            catalog_subscription,
            unavailable_catalog_subscription,
        })
    }

    fn cleanly_settled(&self) -> bool {
        self.client.child_cleanup_complete()
            && self.client.transport_is_closed()
            && !self.client.has_pending_cleanup_error()
            && self.client.cleanup_error.is_none()
    }

    fn schedule_backoff(&mut self) {
        self.retain_request_id_floor();
        let attempts = self
            .recovery
            .as_ref()
            .expect("recovery incident retained")
            .attempts;
        let delay = jittered_delay(self.policy, attempts, self.jitter_seed, self.jitter_counter);
        self.jitter_counter = self.jitter_counter.wrapping_add(1);
        let incident = self.recovery.as_mut().expect("recovery incident retained");
        incident.acknowledgement_deadline = None;
        incident.phase = RecoveryPhase::Waiting {
            until: Instant::now() + delay,
        };
    }

    async fn fail_and_close(&mut self, cx: &Cx, error: StdioRestartError) -> StdioRestartError {
        self.circuit = Some(error.clone());
        match self.client.close_with_cx(cx).await {
            Ok(()) if self.cleanly_settled() => error,
            Ok(()) => {
                let error = StdioRestartError::Cleanup(McpError::internal_error(
                    "Stdio ownership remains unsettled",
                ));
                self.circuit = Some(error.clone());
                error
            }
            Err(cleanup) => {
                let error = StdioRestartError::Cleanup(cleanup);
                self.circuit = Some(error.clone());
                error
            }
        }
    }

    /// Permanently disables recovery and awaits cleanup of the retained child.
    /// Calling again retries unfinished cleanup; it can never spawn a process.
    pub async fn close_with_cx(&mut self, cx: &Cx) -> McpResult<()> {
        self.closed = true;
        self.catalog_subscription = None;
        CallerContextFuture::new(cx, self.client.close_with_cx(cx)).await
    }
}

impl ClientBuilder {
    /// Connects a Unix stdio session with bounded, policy-preserving recovery.
    pub async fn connect_supervised_stdio_with_cx(
        self,
        cx: &Cx,
        command: &str,
        args: &[&str],
        policy: StdioRestartPolicy,
    ) -> Result<SupervisedStdioClient, StdioRestartError> {
        SupervisedStdioClient::connect(cx, self, command, args, policy).await
    }
}

fn validate_arguments(builder: &ClientBuilder, command: &str, args: &[&str]) -> McpResult<()> {
    if command.len() > 16 * 1024
        || args.len() > 1024
        || args
            .iter()
            .fold(0usize, |total, arg| total.saturating_add(arg.len()))
            > 1024 * 1024
    {
        return Err(McpError::invalid_params(
            "Invalid or oversized supervised stdio command/arguments",
        ));
    }
    builder.validate_stdio_launch(command, args)
}

fn admit_caller(
    cx: &Cx,
    cancellation: Option<&McpRequestCancellation>,
) -> Result<Cx, StdioRestartError> {
    let caller = with_caller_context(cx, || Cx::current().expect("explicit caller installed"));
    if caller.checkpoint().is_err()
        || cancellation.is_some_and(McpRequestCancellation::is_cancel_requested)
    {
        return Err(StdioRestartError::Cancelled);
    }
    let caps = caller.capabilities();
    if !caps.spawn || !caps.io || !caps.time || caller.timer_driver().is_none() {
        return Err(StdioRestartError::CallerUnavailable);
    }
    Ok(caller)
}

fn bounded_deadline(cx: &Cx, window: Duration) -> Instant {
    Instant::now()
        + cx.budget()
            .remaining_time(cx.now())
            .map_or(window, |remaining| remaining.min(window))
}

// Deterministic equal jitter from one core entropy draw: [base/2, base]. The
// capped exponential base is never exceeded and no fresh ambient RNG is used.
fn jittered_delay(policy: StdioRestartPolicy, attempts: u32, seed: u64, counter: u64) -> Duration {
    let base = policy
        .initial_backoff
        .saturating_mul(1u32 << attempts.min(31))
        .min(policy.max_backoff);
    let nanos = base.as_nanos() as u64;
    let half = nanos / 2;
    let mut random = seed.wrapping_add(counter.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    random = (random ^ (random >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    random = (random ^ (random >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    random ^= random >> 31;
    Duration::from_nanos(half + random % (nanos - half + 1)).max(Duration::from_nanos(1))
}

async fn wait_slice(
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    delay: Duration,
) -> Result<(), StdioRestartError> {
    let mut sleep = std::pin::pin!(asupersync::time::sleep(cx.now(), delay));
    let mut cancelled = std::pin::pin!(cancellation.cancelled());
    poll_fn(|task_cx| {
        if cx.checkpoint().is_err() || cancelled.as_mut().poll(task_cx).is_ready() {
            return Poll::Ready(Err(StdioRestartError::Cancelled));
        }
        sleep.as_mut().poll(task_cx).map(|()| Ok(()))
    })
    .await
}

#[cfg(all(test, feature = "legacy-2024-11-05"))]
mod negotiation_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientProtocolPlan, ProtocolPolicy, RequestTimeoutPolicy, StdioRequestExecution,
        StdioRequestExecutor,
    };
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

    // Every process accepts discovery only as its first message. A tool commits
    // an observable effect and exits WITHOUT a response. A replacement records
    // a new discovery and remains idle until the caller explicitly sends work.
    const PEER: &str = r#"
printf '%s\n' start >> "$SUPERVISION_LOG"
IFS= read -r discovery || exit 81
case "$discovery" in *'"method":"server/discover"'*) ;; *) exit 82 ;; esac
discovery_id=$(printf '%s\n' "$discovery" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
case "$discovery_id" in ''|*[!0-9]*) exit 83 ;; esac
printf '%s\n' discovery >> "$SUPERVISION_LOG"
printf 'discovery-id:%s\n' "$discovery_id" >> "$SUPERVISION_LOG"
first_process=no
if [ ! -f "$SUPERVISION_FIRST" ]; then first_process=yes; fi
if [ "$first_process" = no ]; then
    case "$SUPERVISION_MODE" in
        recover-discovery-crash)
            if [ ! -f "$SUPERVISION_FIRST.crashed" ]; then
                : > "$SUPERVISION_FIRST.crashed"
                printf '%s\n' discovery-crash-wait >> "$SUPERVISION_LOG"
                while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
                exit 24
            fi
            ;;
        recover-discovery-malformed)
            printf '%s\n' 'not-json'
            exit 24
            ;;
        recover-discovery-rejected)
            printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"unsupported"}}\n' "$discovery_id"
            exit 24
            ;;
    esac
fi
if [ "$SUPERVISION_MODE" = gated ] && [ -f "$SUPERVISION_FIRST" ]; then
    while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
fi
: > "$SUPERVISION_FIRST"
printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"restart-peer","version":"1"}}}}\n' "$discovery_id"
if [ "$SUPERVISION_MODE" = idle-exit ] && [ "$first_process" = yes ]; then exit 23; fi
if [ "$SUPERVISION_MODE" = live-stdin ]; then
    exec 0<&-
    printf '%s\n' stdin-closed >> "$SUPERVISION_LOG"
    exec sleep 30
fi
while IFS= read -r request; do
    request_id=$(printf '%s\n' "$request" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
    case "$request" in
        *'"method":"tools/list"'*)
            printf '%s\n' list >> "$SUPERVISION_LOG"
            printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}}\n' "$request_id"
            ;;
        *'"method":"subscriptions/listen"'*)
            printf '%s\n' listen >> "$SUPERVISION_LOG"
            printf 'listen-id:%s\n' "$request_id" >> "$SUPERVISION_LOG"
            if [ "$SUPERVISION_MODE" = listen-exit ] && [ "$first_process" = yes ]; then
                exit 23
            fi
            accepted='{"toolsListChanged":true}'
            if [ "$first_process" = no ]; then
                case "$SUPERVISION_MODE" in
                    restore-rejected-exit|restore-broadens-exit|restore-malformed-exit|restore-live-eof)
                        printf '%s\n' restore-wait >> "$SUPERVISION_LOG"
                        while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
                        ;;
                esac
                case "$SUPERVISION_MODE" in
                    restore-rejected|restore-rejected-exit)
                        printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"unsupported"}}\n' "$request_id"
                        if [ "$SUPERVISION_MODE" = restore-rejected-exit ]; then exit 24; fi
                        continue
                        ;;
                    restore-broadens|restore-broadens-exit) accepted='{"toolsListChanged":true,"promptsListChanged":true}' ;;
                    restore-malformed-exit)
                        printf '%s\n' 'not-json'
                        exit 24
                        ;;
                    restore-live-eof)
                        printf '%s\n' stdout-closed >> "$SUPERVISION_LOG"
                        exec 1>&-
                        while IFS= read -r ignored; do :; done
                        exit 0
                        ;;
                    restore-crash)
                        if [ ! -f "$SUPERVISION_FIRST.restore-crashed" ]; then
                            : > "$SUPERVISION_FIRST.restore-crashed"
                            printf '%s\n' restore-wait >> "$SUPERVISION_LOG"
                            while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
                            exit 24
                        fi
                        ;;
                    restore-silent) continue ;;
                    restore-gated)
                        printf '%s\n' restore-wait >> "$SUPERVISION_LOG"
                        while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
                        ;;
                esac
            fi
            printf '{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":%s},"notifications":%s}}\n' "$request_id" "$accepted"
            if [ "$first_process" = no ] && [ "$SUPERVISION_MODE" = restore-broadens-exit ]; then exit 24; fi
            if [ "$SUPERVISION_MODE" = subscription-terminal ]; then
                printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":%s}}}\n' "$request_id" "$request_id"
            else
                printf '{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":%s}}}\n' "$request_id"
            fi
            ;;
        *'"method":"notifications/cancelled"'*)
            printf '%s\n' cancel >> "$SUPERVISION_LOG"
            ;;
        *'"method":"tools/call"'*'"name":"held"'*)
            # Leave a sibling outstanding while a blocking call owns ingress.
            printf '%s\n' held >> "$SUPERVISION_LOG"
            if [ "$SUPERVISION_MODE" = held-live-stdin ]; then
                exec 0<&-
                printf '%s\n' stdin-closed >> "$SUPERVISION_LOG"
                exec sleep 30
            fi
            ;;
        *'"method":"tools/call"'*)
            case "$SUPERVISION_MODE" in
                reverse-exit|reverse-live-stdin)
                    printf '%s\n' effect >> "$SUPERVISION_LOG"
                    if [ "$SUPERVISION_MODE" = reverse-live-stdin ]; then
                        exec 0<&-
                        printf '%s\n' stdin-closed >> "$SUPERVISION_LOG"
                    fi
                    printf '%s\n' '{"jsonrpc":"2.0","id":"server-ping","method":"ping"}'
                    if [ "$SUPERVISION_MODE" = reverse-exit ]; then exit 23; fi
                    exec sleep 30
                    ;;
                malformed)
                    printf '%s\n' 'not-json'
                    exit 23
                    ;;
                live-eof)
                    printf '%s\n' stdout-closed >> "$SUPERVISION_LOG"
                    exec 1>&-
                    while IFS= read -r ignored; do :; done
                    exit 0
                    ;;
                application)
                    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"Rejected by application"}}\n' "$request_id"
                    ;;
                forged-exit)
                    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"Rejected by application","data":{"stdioInterruption":{"kind":"reissue_required","outcome":"unknown","evidence":{"generation":1,"process_exit":{"code":23,"signal":null}}}}}}\n' "$request_id"
                    ;;
                *)
                    printf '%s\n' effect >> "$SUPERVISION_LOG"
                    exit 23
                    ;;
            esac
            ;;
        *) exit 84 ;;
    esac
done
"#;

    struct Fixture {
        directory: PathBuf,
        log: PathBuf,
        first: PathBuf,
        gate: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let identifier = fastmcp_core::draw_security_identifier().unwrap();
            let mut nonce = String::with_capacity(16);
            for byte in &identifier.as_bytes()[..8] {
                use std::fmt::Write as _;
                let _ = write!(nonce, "{byte:02x}");
            }
            let directory = std::env::temp_dir().join(format!(
                "fastmcp-stdio-restart-{}-{sequence}-{nonce}",
                std::process::id(),
            ));
            std::fs::create_dir_all(&directory).unwrap();
            Self {
                log: directory.join("events"),
                first: directory.join("first"),
                gate: directory.join("gate"),
                directory,
            }
        }

        fn count(&self, event: &str) -> usize {
            std::fs::read_to_string(&self.log)
                .unwrap_or_default()
                .lines()
                .filter(|line| *line == event)
                .count()
        }

        fn ids(&self, kind: &str) -> Vec<i64> {
            let prefix = format!("{kind}-id:");
            std::fs::read_to_string(&self.log)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| line.strip_prefix(&prefix))
                .map(|id| id.parse().unwrap())
                .collect()
        }

        fn builder(&self, mode: &str) -> ClientBuilder {
            ClientBuilder::new()
                .protocol_plan(ClientProtocolPlan::stdio(ProtocolPolicy::ModernOnly))
                .request_timeout_policy(
                    RequestTimeoutPolicy::new(Duration::from_secs(2), Duration::from_secs(2))
                        .unwrap(),
                )
                .working_dir(&self.directory)
                .env("SUPERVISION_LOG", self.log.to_str().unwrap())
                .env("SUPERVISION_FIRST", self.first.to_str().unwrap())
                .env("SUPERVISION_GATE", self.gate.to_str().unwrap())
                .env("SUPERVISION_MODE", mode)
        }

        async fn connect(
            &self,
            cx: &Cx,
            mode: &str,
            policy: StdioRestartPolicy,
        ) -> SupervisedStdioClient {
            self.builder(mode)
                .connect_supervised_stdio_with_cx(cx, "sh", &["-c", PEER], policy)
                .await
                .unwrap()
        }
    }

    fn quick_policy(attempts: u32) -> StdioRestartPolicy {
        StdioRestartPolicy::new(
            attempts,
            Duration::from_secs(5),
            Duration::from_millis(1),
            Duration::from_millis(5),
        )
        .unwrap()
    }

    fn issue_effect(
        owner: &mut SupervisedStdioClient,
        cx: &Cx,
    ) -> (StdioRequestExecutor, StdioRequestExecution) {
        let client = owner.client_mut().unwrap();
        let executor = client.multiplexed_stdio_executor().unwrap();
        let request = client
            .start_multiplexed_request(
                cx,
                "tools/call",
                Some(json!({
                    "name": "effect", "arguments": {},
                })),
            )
            .unwrap();
        (executor, request)
    }

    async fn wait_for_exit(owner: &mut SupervisedStdioClient, cx: &Cx) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if owner
                .client
                .child
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_some()
            {
                return;
            }
            assert!(Instant::now() < deadline, "fixture child did not exit");
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
    }

    async fn crash(
        owner: &mut SupervisedStdioClient,
        cx: &Cx,
    ) -> (StdioRequestExecutor, StdioRequestExecution, McpError) {
        let (executor, request) = issue_effect(owner, cx);
        wait_for_exit(owner, cx).await;
        let error = owner
            .client_mut()
            .unwrap()
            .drive_multiplexed_stdio(cx)
            .unwrap_err();
        (executor, request, error)
    }

    fn catalog_filter() -> fastmcp_protocol::SubscriptionFilter {
        fastmcp_protocol::SubscriptionFilter {
            tools_list_changed: Some(true),
            ..Default::default()
        }
    }

    async fn open_catalog(owner: &mut SupervisedStdioClient, cx: &Cx) -> RequestId {
        open_catalog_with_lifetime(owner, cx, cx, &McpRequestCancellation::new()).await
    }

    async fn open_catalog_with_lifetime(
        owner: &mut SupervisedStdioClient,
        observer: &Cx,
        caller: &Cx,
        cancellation: &McpRequestCancellation,
    ) -> RequestId {
        let id = owner
            .open_subscriptions_listener(
                caller,
                cancellation,
                catalog_filter(),
                SubscriptionTimeoutPolicy::default(),
            )
            .await
            .unwrap();
        assert!(matches!(
            owner.next_subscription_event_with_cx(observer, cancellation).await.unwrap(),
            StdioSubscriptionEvent::Acknowledged(filter) if filter == catalog_filter(),
        ));
        assert!(matches!(
            owner
                .next_subscription_event_with_cx(observer, cancellation)
                .await
                .unwrap(),
            StdioSubscriptionEvent::Notification(crate::ServerNotification::ToolsListChanged(_)),
        ));
        id
    }

    async fn drop_recovery_after_listen(
        owner: &mut SupervisedStdioClient,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        fixture: &Fixture,
    ) {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut recovery = Box::pin(owner.recover(cx, cancellation));
        loop {
            poll_fn(|task_cx| {
                assert!(recovery.as_mut().poll(task_cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if fixture.count("listen") == 2 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "replacement listen was never committed"
            );
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
    }

    #[test]
    fn supervised_stdio_subscription_recovery_reports_gap_and_fresh_ids_without_rpc_replay() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                let old_subscription = open_catalog(&mut owner, &cx).await;
                let (old_executor, mut old_request, error) = crash(&mut owner, &cx).await;
                let interrupted = StdioInterruptedRequest::from_error(&error).unwrap();
                let old_request_id = old_request.request_id().clone();
                assert!(matches!(
                    owner
                        .next_subscription_event_with_cx(&cx, &McpRequestCancellation::new())
                        .await,
                    Err(StdioRestartError::Subscription(_)),
                ));
                assert!(
                    owner.client.live_catalog_subscription.is_some(),
                    "the supervised error observation retains the interrupted listener owner"
                );
                let recovery = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!((recovery.previous_generation, recovery.generation), (1, 2));
                let restored = recovery.catalog_subscription.unwrap();
                assert_eq!(restored.previous_subscription_id, old_subscription);
                assert_ne!(restored.subscription_id, old_subscription);
                assert_ne!(restored.subscription_id, old_request_id);
                let discoveries = fixture.ids("discovery");
                let listeners = fixture.ids("listen");
                assert_eq!(discoveries.len(), 2);
                assert_eq!(listeners.len(), 2);
                assert!(discoveries[1] > listeners[0]);
                assert!(listeners[1] > discoveries[1]);
                assert_eq!(restored.subscription_id, RequestId::Number(listeners[1]));
                assert_eq!(fixture.count("effect"), 1);
                let old_error = old_executor
                    .try_take_response(&mut old_request)
                    .unwrap_err();
                assert_eq!(
                    StdioInterruptedRequest::from_error(&old_error),
                    Some(interrupted)
                );
                let cancellation = McpRequestCancellation::new();
                assert!(matches!(
                    owner.next_subscription_event_with_cx(&cx, &cancellation).await.unwrap(),
                    StdioSubscriptionEvent::Acknowledged(filter) if filter == catalog_filter(),
                ));
                assert!(matches!(
                    owner
                        .next_subscription_event_with_cx(&cx, &cancellation)
                        .await
                        .unwrap(),
                    StdioSubscriptionEvent::Notification(
                        crate::ServerNotification::ToolsListChanged(_)
                    ),
                ));
                owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(&cx, &cancellation, "tools/list", json!({}))
                    .await
                    .unwrap();
                assert_eq!(
                    fixture.count("list"),
                    1,
                    "ordinary RPCs remain usable beside the listener"
                );
                assert_eq!(
                    fixture.count("effect"),
                    1,
                    "restoration never replays the uncertain tool call"
                );
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_subscription_repeated_recovery_preserves_absolute_deadline() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                open_catalog(&mut owner, &cx).await;
                let original_deadline = owner
                    .catalog_subscription
                    .as_ref()
                    .unwrap()
                    .lifetime
                    .absolute_deadline;
                let cancellation = McpRequestCancellation::new();
                for generation in 2..=3 {
                    let _ = crash(&mut owner, &cx).await;
                    let recovered = owner.recover(&cx, &cancellation).await.unwrap();
                    assert_eq!(recovered.generation, generation);
                    assert!(recovered.catalog_subscription.is_some());
                    let live = owner.client.live_catalog_subscription.as_ref().unwrap();
                    let restored = live.execution.execution.subscription_lifetime().unwrap();
                    assert_eq!(
                        restored.absolute_deadline, original_deadline,
                        "restarting the process must not renew the listener lifetime"
                    );
                    assert_eq!(
                        owner
                            .catalog_subscription
                            .as_ref()
                            .unwrap()
                            .lifetime
                            .absolute_deadline,
                        original_deadline
                    );
                    assert!(matches!(
                        owner
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await
                            .unwrap(),
                        StdioSubscriptionEvent::Acknowledged(_)
                    ));
                    assert!(matches!(
                        owner
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await
                            .unwrap(),
                        StdioSubscriptionEvent::Notification(_)
                    ));
                }
                assert_eq!(fixture.count("listen"), 3);
                assert_eq!(fixture.count("effect"), 2);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_subscription_original_cancellation_during_disconnect_is_terminal() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let subscription_caller = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for cancel_caller in [false, true] {
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                let cancellation = McpRequestCancellation::new();
                open_catalog_with_lifetime(&mut owner, &cx, &subscription_caller, &cancellation)
                    .await;
                let _ = crash(&mut owner, &cx).await;
                if cancel_caller {
                    subscription_caller.set_cancel_requested(true);
                } else {
                    cancellation.cancel();
                }
                let recovered = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovered.generation, 2);
                assert!(recovered.catalog_subscription.is_none());
                assert!(owner.catalog_subscription.is_none());
                assert!(owner.client.live_catalog_subscription.is_none());
                assert_eq!(
                    fixture.count("listen"),
                    1,
                    "fresh recovery authority cannot revive the original cancelled listener"
                );
                assert!(cx.checkpoint().is_ok());
                owner.close_with_cx(&cx).await.unwrap();
            }
        });
    }

    #[test]
    fn supervised_stdio_subscription_original_clock_expiring_during_discovery_is_terminal() {
        use asupersync::time::{TimerDriverHandle, VirtualClock};
        use asupersync::{Budget, Time};
        use std::sync::Arc;

        let clock = Arc::new(VirtualClock::new());
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_timer_driver(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock)))
            .build()
            .unwrap();
        let original_deadline = Time::from_nanos(3_600_000_000_000);
        let subscription_caller =
            runtime.request_cx_with_budget(Budget::INFINITE.with_deadline(original_deadline));
        let mut scenario = Box::pin(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture.connect(&cx, "gated", quick_policy(3)).await;
            let cancellation = McpRequestCancellation::new();
            open_catalog_with_lifetime(&mut owner, &cx, &subscription_caller, &cancellation).await;
            let _ = crash(&mut owner, &cx).await;
            let recovery_cancellation = McpRequestCancellation::new();
            let mut recovery = Box::pin(owner.recover(&cx, &recovery_cancellation));
            let fixture_deadline = Instant::now() + Duration::from_secs(3);
            while fixture.count("discovery") < 2 {
                poll_fn(|task_cx| {
                    assert!(recovery.as_mut().poll(task_cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert!(Instant::now() < fixture_deadline);
                asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
            }
            // Both contexts use one runtime. Only the original has this
            // finite budget; the fresh recovery caller cannot replace it.
            assert!(subscription_caller.now() < original_deadline);
            clock.advance(original_deadline.duration_since(subscription_caller.now()));
            assert!(subscription_caller.now() >= original_deadline);
            std::fs::write(&fixture.gate, b"discovery").unwrap();
            let recovered = recovery.await.unwrap();
            assert_eq!(recovered.generation, 2);
            assert!(recovered.catalog_subscription.is_none());
            assert!(owner.client.live_catalog_subscription.is_none());
            assert_eq!(fixture.count("listen"), 1);
            assert!(cx.checkpoint().is_ok());
            owner.close_with_cx(&cx).await.unwrap();
        });
        // This test owns virtual time. Advance between polls while the real
        // subprocess reaches each gate; no second runtime lends I/O authority.
        runtime.block_on(poll_fn(|task_cx| {
            let result = scenario.as_mut().poll(task_cx);
            if result.is_pending() {
                clock.advance(1_000_000);
                task_cx.waker().wake_by_ref();
            }
            result
        }));
        drop(scenario);
        drop(subscription_caller);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    #[test]
    fn supervised_stdio_subscription_cancelled_through_either_api_is_not_resurrected() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for raw_client in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                    open_catalog(&mut owner, &cx).await;
                    if raw_client {
                        owner
                            .client_mut()
                            .unwrap()
                            .cancel_live_catalog_subscription(&cx)
                            .unwrap();
                    } else {
                        owner.cancel_live_catalog_subscription(&cx).unwrap();
                    }
                    let _ = crash(&mut owner, &cx).await;
                    let recovery = owner
                        .recover(&cx, &McpRequestCancellation::new())
                        .await
                        .unwrap();
                    assert!(recovery.catalog_subscription.is_none());
                    assert!(owner.catalog_subscription.is_none());
                    assert_eq!(fixture.count("listen"), 1);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_recovery_requires_the_interrupted_listener_receipt() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for consume in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                    let old = open_catalog(&mut owner, &cx).await;
                    let (executor, mut effect, failure) = crash(&mut owner, &cx).await;
                    let loss = StdioInterruptedRequest::from_error(&failure).unwrap();
                    let live = owner.client.live_catalog_subscription.as_mut().unwrap();
                    assert_eq!(live.execution.request_id(), &old);
                    if consume {
                        // Retire only the executor receipt. The listener slot
                        // outlives it, just as it does after retention expiry.
                        let error = executor.try_take_response(&mut live.execution).unwrap_err();
                        assert_eq!(StdioInterruptedRequest::from_error(&error), Some(loss));
                        assert_eq!(live.execution.execution.terminal_reason(), None);
                    }
                    assert!(owner.catalog_subscription.is_some());
                    let recovery = owner
                        .recover(&cx, &McpRequestCancellation::new())
                        .await
                        .unwrap();
                    assert_eq!(recovery.generation, 2);
                    if consume {
                        assert!(recovery.catalog_subscription.is_none());
                        assert!(owner.catalog_subscription.is_none());
                        assert_eq!(fixture.count("listen"), 1);
                    } else {
                        let restored = recovery.catalog_subscription.unwrap();
                        assert_eq!(restored.previous_subscription_id, old);
                        assert_ne!(restored.subscription_id, old);
                        assert_eq!(fixture.count("listen"), 2);
                    }
                    let error = executor.try_take_response(&mut effect).unwrap_err();
                    assert_eq!(StdioInterruptedRequest::from_error(&error), Some(loss));
                    assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_subscription_raw_retirement_after_observed_exit_is_not_resurrected() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for raw_cancel in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                    open_catalog(&mut owner, &cx).await;
                    let _ = crash(&mut owner, &cx).await;
                    let cancellation = McpRequestCancellation::new();
                    assert!(matches!(
                        owner
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await,
                        Err(StdioRestartError::Subscription(_)),
                    ));
                    assert!(owner.catalog_subscription.is_some());
                    assert!(owner.client.live_catalog_subscription.is_some());
                    if raw_cancel {
                        owner
                            .client_mut()
                            .unwrap()
                            .cancel_live_catalog_subscription(&cx)
                            .unwrap();
                    } else {
                        assert!(
                            owner
                                .client_mut()
                                .unwrap()
                                .next_subscription_event_with_cx(&cx, &cancellation)
                                .await
                                .is_err()
                        );
                    }
                    assert!(owner.client.live_catalog_subscription.is_none());
                    let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                    assert!(recovery.catalog_subscription.is_none());
                    assert!(owner.catalog_subscription.is_none());
                    assert_eq!(fixture.count("listen"), 1);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_subscription_terminal_consumed_through_raw_client_is_not_resurrected() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture
                    .connect(&cx, "subscription-terminal", quick_policy(3))
                    .await;
                let cancellation = McpRequestCancellation::new();
                owner
                    .open_subscriptions_listener(
                        &cx,
                        &cancellation,
                        catalog_filter(),
                        SubscriptionTimeoutPolicy::default(),
                    )
                    .await
                    .unwrap();
                assert!(matches!(
                    owner
                        .client_mut()
                        .unwrap()
                        .next_subscription_event_with_cx(&cx, &cancellation)
                        .await
                        .unwrap(),
                    StdioSubscriptionEvent::Acknowledged(_)
                ));
                assert!(matches!(
                    owner
                        .client_mut()
                        .unwrap()
                        .next_subscription_event_with_cx(&cx, &cancellation)
                        .await
                        .unwrap(),
                    StdioSubscriptionEvent::Terminal
                ));
                let _ = crash(&mut owner, &cx).await;
                let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                assert!(recovery.catalog_subscription.is_none());
                assert!(owner.catalog_subscription.is_none());
                assert_eq!(fixture.count("listen"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_subscription_dropped_restoration_resumes_one_committed_listen() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "restore-gated", quick_policy(3)).await;
                let old_id = open_catalog(&mut owner, &cx).await;
                let _ = crash(&mut owner, &cx).await;
                let cancellation = McpRequestCancellation::new();
                drop_recovery_after_listen(&mut owner, &cx, &cancellation, &fixture).await;
                assert!(matches!(
                    owner.recovery.as_ref().unwrap().phase,
                    RecoveryPhase::Restoring
                ));
                let original_deadline = owner.recovery.as_ref().unwrap().deadline;
                let original_ack_deadline =
                    owner.recovery.as_ref().unwrap().acknowledgement_deadline;
                let id = owner
                    .client
                    .live_catalog_subscription
                    .as_ref()
                    .unwrap()
                    .execution
                    .request_id()
                    .clone();
                assert_eq!(
                    owner.generation(),
                    1,
                    "an unacknowledged replacement stays unpublished"
                );
                assert!(matches!(
                    owner.client_mut(),
                    Err(StdioRestartError::RecoveryInProgress)
                ));
                drop_recovery_after_listen(&mut owner, &cx, &cancellation, &fixture).await;
                assert_eq!(owner.recovery.as_ref().unwrap().deadline, original_deadline);
                assert_eq!(
                    owner.recovery.as_ref().unwrap().acknowledgement_deadline,
                    original_ack_deadline
                );
                std::fs::write(&fixture.gate, b"acknowledge").unwrap();
                let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                assert_eq!(
                    recovery.catalog_subscription,
                    Some(StdioSubscriptionRecovery {
                        previous_subscription_id: old_id,
                        subscription_id: id,
                    })
                );
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(fixture.count("start"), 2);
                assert_eq!(fixture.count("listen"), 2);
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_subscription_cancelled_restoration_settles_then_uses_fresh_attempt_ids() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "restore-gated", quick_policy(3)).await;
                let old_id = open_catalog(&mut owner, &cx).await;
                let _ = crash(&mut owner, &cx).await;
                let cancellation = McpRequestCancellation::new();
                drop_recovery_after_listen(&mut owner, &cx, &cancellation, &fixture).await;
                let original_deadline = owner.recovery.as_ref().unwrap().deadline;
                cancellation.cancel();
                assert!(matches!(
                    owner.recover(&cx, &cancellation).await,
                    Err(StdioRestartError::Cancelled)
                ));
                assert!(owner.client.child_cleanup_complete());
                assert_eq!(owner.generation(), 1);
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(owner.recovery.as_ref().unwrap().deadline, original_deadline);
                std::fs::write(&fixture.gate, b"acknowledge").unwrap();
                let recovery = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovery.attempts, 2);
                assert_eq!(
                    recovery
                        .catalog_subscription
                        .as_ref()
                        .unwrap()
                        .previous_subscription_id,
                    old_id
                );
                let listeners = fixture.ids("listen");
                let discoveries = fixture.ids("discovery");
                assert_eq!(listeners.len(), 3);
                assert_eq!(discoveries.len(), 3);
                assert!(listeners.windows(2).all(|pair| pair[0] < pair[1]));
                assert!(discoveries.windows(2).all(|pair| pair[0] < pair[1]));
                assert!(
                    discoveries[2] > listeners[1],
                    "cancelled attempts cannot refund IDs"
                );
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_subscription_rejection_or_broadened_ack_keeps_replacement_unpublished() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in ["restore-rejected", "restore-broadens"] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, mode, quick_policy(3)).await;
                    open_catalog(&mut owner, &cx).await;
                    let _ = crash(&mut owner, &cx).await;
                    assert!(matches!(
                        owner.recover(&cx, &McpRequestCancellation::new()).await,
                        Err(StdioRestartError::Subscription(_))
                    ));
                    assert_eq!(owner.generation(), 1);
                    assert!(owner.client.child_cleanup_complete());
                    assert!(matches!(
                        owner.recover(&cx, &McpRequestCancellation::new()).await,
                        Err(StdioRestartError::Subscription(_))
                    ));
                    assert_eq!(owner.restart_attempts(), 1);
                    assert_eq!(fixture.count("listen"), 2);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_subscription_restoration_crash_uses_original_attempt_budget() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for attempts in [1, 2] {
                    let fixture = Fixture::new();
                    let mut owner = fixture
                        .connect(&cx, "restore-crash", quick_policy(attempts))
                        .await;
                    let old_id = open_catalog(&mut owner, &cx).await;
                    let _ = crash(&mut owner, &cx).await;
                    let cancellation = McpRequestCancellation::new();
                    drop_recovery_after_listen(&mut owner, &cx, &cancellation, &fixture).await;
                    let original_deadline = owner.recovery.as_ref().unwrap().deadline;
                    assert!(matches!(
                        owner.recovery.as_ref().unwrap().phase,
                        RecoveryPhase::Restoring
                    ));
                    assert_eq!(owner.generation(), 1);
                    assert_eq!(owner.restart_attempts(), 1);
                    assert_eq!(owner.catalog_subscription.as_ref().unwrap().request_id, old_id);
                    std::fs::write(&fixture.gate, b"exit").unwrap();
                    wait_for_exit(&mut owner, &cx).await;

                    let result = owner.recover(&cx, &cancellation).await;
                    if attempts == 1 {
                        assert!(matches!(result, Err(StdioRestartError::AttemptsExhausted)));
                        assert_eq!(owner.generation(), 1);
                        assert_eq!(owner.recovery.as_ref().unwrap().deadline, original_deadline);
                        assert!(owner.cleanly_settled());
                        assert!(matches!(
                            owner.recover(&cx, &McpRequestCancellation::new()).await,
                            Err(StdioRestartError::AttemptsExhausted)
                        ));
                        assert_eq!(fixture.count("start"), 2);
                    } else {
                        let recovery = result.unwrap();
                        assert_eq!((recovery.previous_generation, recovery.generation), (1, 2));
                        assert_eq!(recovery.attempts, 2);
                        // The failed replacement's exit is not substituted for
                        // the original interrupted generation's crash evidence.
                        assert_eq!(recovery.process_exit.code, Some(23));
                        let restored = recovery.catalog_subscription.unwrap();
                        assert_eq!(restored.previous_subscription_id, old_id);
                        let discoveries = fixture.ids("discovery");
                        let listeners = fixture.ids("listen");
                        assert_eq!(discoveries.len(), 3);
                        assert_eq!(listeners.len(), 3);
                        assert!(discoveries.windows(2).all(|pair| pair[0] < pair[1]));
                        assert!(listeners.windows(2).all(|pair| pair[0] < pair[1]));
                        assert!(discoveries[2] > listeners[1]);
                        assert_eq!(restored.subscription_id, RequestId::Number(listeners[2]));
                        assert!(matches!(
                            owner
                                .next_subscription_event_with_cx(&cx, &cancellation)
                                .await
                                .unwrap(),
                            StdioSubscriptionEvent::Acknowledged(filter) if filter == catalog_filter()
                        ));
                        assert!(matches!(
                            owner
                                .next_subscription_event_with_cx(&cx, &cancellation)
                                .await
                                .unwrap(),
                            StdioSubscriptionEvent::Notification(
                                crate::ServerNotification::ToolsListChanged(_)
                            )
                        ));
                        owner
                            .client_mut()
                            .unwrap()
                            .request_core_with_cx(&cx, &cancellation, "tools/list", json!({}))
                            .await
                            .unwrap();
                        assert_eq!(fixture.count("list"), 1);
                    }
                    assert_eq!(owner.restart_attempts(), u64::from(attempts));
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_subscription_protocol_exit_or_live_eof_never_authorizes_retry() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in [
                    "restore-rejected-exit",
                    "restore-broadens-exit",
                    "restore-malformed-exit",
                    "restore-live-eof",
                ] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, mode, quick_policy(3)).await;
                    open_catalog(&mut owner, &cx).await;
                    let _ = crash(&mut owner, &cx).await;
                    let cancellation = McpRequestCancellation::new();
                    drop_recovery_after_listen(&mut owner, &cx, &cancellation, &fixture).await;
                    std::fs::write(&fixture.gate, b"respond").unwrap();
                    if mode == "restore-live-eof" {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        while fixture.count("stdout-closed") == 0 {
                            assert!(Instant::now() < deadline, "fixture did not close stdout");
                            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
                        }
                        assert!(
                            owner
                                .client
                                .child
                                .as_mut()
                                .unwrap()
                                .try_wait()
                                .unwrap()
                                .is_none()
                        );
                    } else {
                        // Even a proven exit cannot turn an earlier malformed
                        // or rejected acknowledgement into restart authority.
                        wait_for_exit(&mut owner, &cx).await;
                    }
                    assert!(matches!(
                        owner.recover(&cx, &cancellation).await,
                        Err(StdioRestartError::Subscription(_))
                    ));
                    assert_eq!(owner.generation(), 1);
                    assert!(owner.cleanly_settled());
                    assert!(matches!(
                        owner.recover(&cx, &McpRequestCancellation::new()).await,
                        Err(StdioRestartError::Subscription(_))
                    ));
                    assert_eq!(owner.restart_attempts(), 1);
                    assert_eq!(fixture.count("listen"), 2);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_subscription_expired_ack_or_recovery_budget_never_publishes() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for acknowledgement in [true, false] {
                    let fixture = Fixture::new();
                    let mut owner = fixture
                        .connect(&cx, "restore-silent", quick_policy(3))
                        .await;
                    open_catalog(&mut owner, &cx).await;
                    let _ = crash(&mut owner, &cx).await;
                    let cancellation = McpRequestCancellation::new();
                    drop_recovery_after_listen(&mut owner, &cx, &cancellation, &fixture).await;
                    let incident = owner.recovery.as_mut().unwrap();
                    assert!(incident.acknowledgement_deadline.unwrap() <= incident.deadline);
                    // Deterministically cross the retained boundary after the live
                    // write, without a load-sensitive sleep or an extra request.
                    if acknowledgement {
                        incident.acknowledgement_deadline = Some(Instant::now());
                    } else {
                        incident.deadline = Instant::now();
                    }
                    let error = owner.recover(&cx, &cancellation).await.unwrap_err();
                    assert!(matches!(
                        error,
                        StdioRestartError::Subscription(_) | StdioRestartError::WindowExpired
                    ));
                    assert_eq!(owner.generation(), 1);
                    assert_eq!(owner.restart_attempts(), 1);
                    assert!(owner.client.child_cleanup_complete());
                    assert_eq!(fixture.count("listen"), 2);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_subscription_invalid_configuration_and_pre_cancel_do_not_send() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                let before = owner.client().peek_next_request_id();
                let invalid = fastmcp_protocol::SubscriptionFilter {
                    resource_subscriptions: Some(vec!["relative/path".to_owned()]),
                    ..catalog_filter()
                };
                assert!(matches!(
                    owner
                        .open_subscriptions_listener(
                            &cx,
                            &McpRequestCancellation::new(),
                            invalid,
                            SubscriptionTimeoutPolicy::default(),
                        )
                        .await,
                    Err(StdioRestartError::Configuration(_))
                ));
                let cancellation = McpRequestCancellation::new();
                cancellation.cancel();
                assert!(matches!(
                    owner
                        .open_subscriptions_listener(
                            &cx,
                            &cancellation,
                            catalog_filter(),
                            SubscriptionTimeoutPolicy::default(),
                        )
                        .await,
                    Err(StdioRestartError::Cancelled)
                ));
                assert_eq!(owner.client().peek_next_request_id(), before);
                assert!(owner.catalog_subscription.is_none());
                assert!(owner.client.live_catalog_subscription.is_none());
                assert_eq!(fixture.count("listen"), 0);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_recovers_without_replaying_committed_effect() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(3)).await;
                assert!(std::path::Path::new(&owner.command).is_absolute());
                assert!(owner.restartable_exit().is_none());
                let (old_executor, mut old_request, error) = crash(&mut owner, &cx).await;
                let interrupted = StdioInterruptedRequest::from_error(&error).unwrap();
                assert_eq!(interrupted.generation, 1);
                assert_eq!(interrupted.process_exit.unwrap().code, Some(23));
                assert_eq!(owner.restartable_exit(), interrupted.process_exit);
                assert_eq!(fixture.count("effect"), 1);
                let event = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(
                    (event.previous_generation, event.generation, event.attempts),
                    (1, 2, 1)
                );
                assert_eq!(owner.generation(), 2);
                assert!(owner.restartable_exit().is_none());
                assert_eq!(fixture.count("start"), 2);
                assert_eq!(fixture.count("discovery"), 2);
                assert_eq!(
                    fixture.count("effect"),
                    1,
                    "uncertain committed RPC must never be replayed"
                );
                let old_error = old_executor
                    .try_take_response(&mut old_request)
                    .unwrap_err();
                assert_eq!(
                    StdioInterruptedRequest::from_error(&old_error),
                    Some(interrupted)
                );
                let result = owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/list",
                        json!({}),
                    )
                    .await
                    .unwrap();
                assert!(matches!(result, crate::CoreResult::Final(_)));
                assert_eq!(fixture.count("list"), 1);
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
                assert!(owner.client().child_cleanup_complete());
                assert!(owner.restartable_exit().is_none());
            });
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn supervised_stdio_blocking_request_recovers_only_after_proven_exit() {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

        // EOF can precede process exit. Observe the exact child without
        // reaping it, leaving the supervisor to collect its own evidence.
        fn exit_before_receive(child: Pid) -> rustix::io::Result<Option<i32>> {
            let limit = Instant::now() + Duration::from_secs(1);
            let flags = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
            while Instant::now() < limit {
                match waitid(WaitId::Pid(child), flags) {
                    Ok(Some(status)) => return Ok(status.exit_status()),
                    Ok(None) | Err(rustix::io::Errno::INTR) => {}
                    Err(error) => return Err(error),
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(None)
        }

        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in ["effect", "live-eof", "malformed"] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, mode, quick_policy(2)).await;
                    let client = owner.client_mut().unwrap();
                    let child = Pid::from_child(client.child.as_ref().unwrap());
                    let executor = client.multiplexed_stdio_executor().unwrap();
                    let mut sibling = executor
                        .execute(
                            &cx,
                            "tools/call",
                            Some(json!({"name": "held", "arguments": {}})),
                        )
                        .unwrap();
                    let cancellation = McpRequestCancellation::new();
                    let mut exit = Ok(None);
                    let error = client
                        .request_core_with_cancellation(
                            &cx,
                            &cancellation,
                            "tools/call",
                            json!({"name": "effect", "arguments": {}}),
                            |_| {
                                if mode != "live-eof" {
                                    exit = exit_before_receive(child);
                                }
                            },
                        )
                        .unwrap_err();
                    if mode != "live-eof" {
                        assert_eq!(exit, Ok(Some(23)), "{mode}");
                    }
                    let pending = executor.try_take_response(&mut sibling).unwrap_err();
                    assert_eq!(pending.code, error.code);
                    assert_eq!(pending.message, error.message);
                    assert_eq!(pending.data, error.data);
                    assert!(owner.cleanly_settled());
                    assert_eq!(owner.restart_attempts(), 0);
                    assert_eq!(fixture.count("start"), 1);
                    let interrupted = StdioInterruptedRequest::from_error(&error);
                    if mode == "effect" {
                        let interrupted = interrupted.unwrap();
                        assert_eq!(interrupted.generation, 1);
                        assert_eq!(interrupted.process_exit.unwrap().code, Some(23));
                        assert_eq!(owner.restartable_exit(), interrupted.process_exit);
                        let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                        assert_eq!((recovery.generation, recovery.attempts), (2, 1));
                        assert_eq!(fixture.count("discovery"), 2);
                        assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                        assert_eq!(fixture.count("list"), 1);
                        assert_eq!(fixture.count("effect"), 1);
                    } else {
                        let expected = if mode == "live-eof" {
                            assert_eq!(fixture.count("stdout-closed"), 1);
                            "Transport closed"
                        } else {
                            crate::TRANSPORT_CODEC_ERROR
                        };
                        assert_eq!(error.message, expected);
                        assert!(interrupted.is_none());
                        assert!(owner.restartable_exit().is_none());
                        assert!(matches!(
                            owner.recover(&cx, &cancellation).await,
                            Err(StdioRestartError::NotRestartable)
                        ));
                        assert_eq!(owner.generation(), 1);
                        assert_eq!(owner.restart_attempts(), 0);
                        assert_eq!(fixture.count("start"), 1);
                    }
                    assert_eq!(fixture.count("held"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_stale_cancellation_cannot_close_a_replacement() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                let (executor, mut stale, loss) = crash(&mut owner, &cx).await;
                let interrupted = StdioInterruptedRequest::from_error(&loss).unwrap();
                let recovery = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovery.generation, 2);
                let fresh = owner.client_mut().unwrap();
                let mut sibling = fresh
                    .start_multiplexed_request(&cx, "tools/list", Some(json!({})))
                    .unwrap();
                let before = fresh.peek_next_request_id();
                let error = fresh.cancel_yielding_stdio_request(&mut stale).unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert_eq!(fresh.peek_next_request_id(), before);
                assert!(fresh.is_initialized());
                assert!(!fresh.transport_is_closed());
                let response = fresh.wait_multiplexed_request(&cx, &mut sibling).unwrap();
                assert_eq!(response.result.unwrap()["tools"], json!([]));
                let old_error = executor.try_take_response(&mut stale).unwrap_err();
                assert_eq!(
                    StdioInterruptedRequest::from_error(&old_error),
                    Some(interrupted)
                );
                assert!(fresh.list_tools().unwrap().is_empty());
                assert_eq!(fixture.count("cancel"), 0);
                assert_eq!(fixture.count("list"), 2);
                assert_eq!(fixture.count("effect"), 1);
                assert_eq!(fixture.count("start"), 2);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    fn fail_cloned_sender(executor: &StdioRequestExecutor, cx: &Cx) -> StdioInterruptedRequest {
        let failure = executor
            .execute(cx, "tools/list", Some(json!({})))
            .unwrap_err();
        let lost = StdioInterruptedRequest::from_error(&failure).unwrap();
        assert_eq!(lost.process_exit, None);
        lost
    }

    #[test]
    fn supervised_stdio_wait_settles_cloned_failure_without_rewriting_terminals() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in ["ready", "cancelled", "lost"] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                    let client = owner.client_mut().unwrap();
                    let mut target = if mode == "ready" {
                        let request = client
                            .start_multiplexed_request(&cx, "tools/list", Some(json!({})))
                            .unwrap();
                        client.drive_multiplexed_stdio(&cx).unwrap();
                        request
                    } else {
                        client
                            .start_multiplexed_request(
                                &cx,
                                "tools/call",
                                Some(json!({"name": "held", "arguments": {}})),
                            )
                            .unwrap()
                    };
                    if mode == "cancelled" {
                        client.cancel_yielding_stdio_request(&mut target).unwrap();
                    }
                    let (executor, mut effect) = issue_effect(&mut owner, &cx);
                    wait_for_exit(&mut owner, &cx).await;
                    let lost = fail_cloned_sender(&executor, &cx);
                    let observed = owner
                        .client_mut()
                        .unwrap()
                        .wait_multiplexed_request(&cx, &mut target);
                    match mode {
                        "ready" => {
                            assert_eq!(observed.unwrap().result.unwrap()["tools"], json!([]));
                        }
                        "cancelled" => {
                            assert_eq!(observed.unwrap_err().code, McpErrorCode::RequestCancelled);
                        }
                        _ => assert_eq!(
                            StdioInterruptedRequest::from_error(&observed.unwrap_err()),
                            Some(lost)
                        ),
                    }
                    assert!(owner.cleanly_settled());
                    assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                    let old_error = executor.try_take_response(&mut effect).unwrap_err();
                    assert_eq!(StdioInterruptedRequest::from_error(&old_error), Some(lost));
                    assert_eq!(fixture.count("list"), usize::from(mode == "ready"));
                    assert_eq!(fixture.count("cancel"), usize::from(mode == "cancelled"));
                    assert_eq!(fixture.count("effect"), 1);
                    assert_eq!(fixture.count("start"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_parked_request_settles_cloned_failure_on_resume() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for typed in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture
                        .connect(&cx, "held-live-stdin", quick_policy(2))
                        .await;
                    let executor = owner.client().multiplexed_stdio_executor().unwrap();
                    let cancellation = McpRequestCancellation::new();
                    let client = owner.client_mut().unwrap();
                    let mut pending = Box::pin(async {
                        let params = json!({"name": "held", "arguments": {}});
                        if typed {
                            client
                                .request_core_with_cx(&cx, &cancellation, "tools/call", params)
                                .await
                                .unwrap_err()
                        } else {
                            client
                                .request_with_cx(&cx, "tools/call", Some(params))
                                .await
                                .unwrap_err()
                        }
                    });
                    poll_fn(|task_cx| {
                        assert!(pending.as_mut().poll(task_cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    // The child closes stdin only after receiving the parked
                    // request. Keep stdout open so no read can supply EOF.
                    wait_for_stdin_marker(&cx, &fixture).await;
                    let lost = fail_cloned_sender(&executor, &cx);
                    let observed = pending.await;
                    assert_eq!(StdioInterruptedRequest::from_error(&observed), Some(lost));
                    assert!(!owner.client().is_initialized());
                    assert!(owner.cleanly_settled());
                    assert!(owner.restartable_exit().is_none());
                    assert!(matches!(
                        owner.recover(&cx, &cancellation).await,
                        Err(StdioRestartError::NotRestartable)
                    ));
                    assert_eq!(fixture.count("held"), 1);
                    assert_eq!(fixture.count("list"), 0);
                    assert_eq!(fixture.count("start"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_listener_observation_of_clone_loss_preserves_opt_in() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for supervised in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                    let old = open_catalog(&mut owner, &cx).await;
                    let (executor, mut effect) = issue_effect(&mut owner, &cx);
                    wait_for_exit(&mut owner, &cx).await;
                    let lost = fail_cloned_sender(&executor, &cx);
                    let cancellation = McpRequestCancellation::new();
                    let observed = if supervised {
                        let error = owner
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await
                            .unwrap_err();
                        let StdioRestartError::Subscription(error) = error else {
                            panic!("expected subscription loss, got {error:?}");
                        };
                        error
                    } else {
                        owner
                            .client_mut()
                            .unwrap()
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await
                            .unwrap_err()
                    };
                    assert_eq!(StdioInterruptedRequest::from_error(&observed), Some(lost));
                    assert!(owner.cleanly_settled());
                    assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                    let old_error = executor.try_take_response(&mut effect).unwrap_err();
                    assert_eq!(StdioInterruptedRequest::from_error(&old_error), Some(lost));
                    let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                    assert_eq!(recovery.generation, 2);
                    if supervised {
                        let restored = recovery.catalog_subscription.unwrap();
                        assert_eq!(restored.previous_subscription_id, old);
                        assert_ne!(restored.subscription_id, old);
                        let ack = owner
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await
                            .unwrap();
                        assert!(matches!(
                            ack,
                            StdioSubscriptionEvent::Acknowledged(filter)
                                if filter == catalog_filter(),
                        ));
                        assert!(matches!(
                            owner
                                .next_subscription_event_with_cx(&cx, &cancellation)
                                .await
                                .unwrap(),
                            StdioSubscriptionEvent::Notification(
                                crate::ServerNotification::ToolsListChanged(_)
                            ),
                        ));
                    } else {
                        assert!(recovery.catalog_subscription.is_none());
                    }
                    assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                    assert_eq!(fixture.count("listen"), 1 + usize::from(supervised));
                    assert_eq!(fixture.count("list"), 1);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_cancel_after_cloned_loss_settles_owner_without_replaying() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for listener in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                    if listener {
                        open_catalog(&mut owner, &cx).await;
                    }
                    let (executor, mut effect) = issue_effect(&mut owner, &cx);
                    wait_for_exit(&mut owner, &cx).await;
                    let lost = fail_cloned_sender(&executor, &cx);
                    if listener {
                        owner.cancel_live_catalog_subscription(&cx).unwrap();
                    } else {
                        owner
                            .client_mut()
                            .unwrap()
                            .cancel_yielding_stdio_request(&mut effect)
                            .unwrap();
                    }
                    assert!(owner.cleanly_settled());
                    assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                    let old_error = executor.try_take_response(&mut effect).unwrap_err();
                    assert_eq!(StdioInterruptedRequest::from_error(&old_error), Some(lost));
                    let recovery = owner
                        .recover(&cx, &McpRequestCancellation::new())
                        .await
                        .unwrap();
                    assert!(recovery.catalog_subscription.is_none());
                    assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                    assert_eq!(fixture.count("listen"), usize::from(listener));
                    assert_eq!(fixture.count("cancel"), 0);
                    assert_eq!(fixture.count("list"), 1);
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    async fn tool_then_disconnect(
        cx: &Cx,
        owner: &mut SupervisedStdioClient,
        fixture: &Fixture,
        live: bool,
    ) -> (StdioRequestExecutor, StdioRequestExecution) {
        if !live {
            let handles = issue_effect(owner, cx);
            wait_for_exit(owner, cx).await;
            return handles;
        }
        let executor = owner.client().multiplexed_stdio_executor().unwrap();
        let target = executor
            .execute(
                cx,
                "tools/call",
                Some(json!({"name": "held", "arguments": {}})),
            )
            .unwrap();
        wait_for_closed_stdin(cx, fixture, owner).await;
        (executor, target)
    }

    #[test]
    fn supervised_stdio_control_disconnect_preserves_siblings_and_recovery() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for deferred in [false, true] {
                    for live in [false, true] {
                        let fixture = Fixture::new();
                        let mode = if live { "held-live-stdin" } else { "effect" };
                        let mut owner = fixture.connect(&cx, mode, quick_policy(2)).await;
                        let old = open_catalog(&mut owner, &cx).await;
                        let (executor, mut target) =
                            tool_then_disconnect(&cx, &mut owner, &fixture, live).await;
                        let client = owner.client_mut().unwrap();
                        let before = client.peek_next_request_id();
                        let error = if deferred {
                            drop(target);
                            client
                                .start_multiplexed_request(&cx, "tools/list", None)
                                .unwrap_err()
                        } else {
                            let error = client
                                .cancel_yielding_stdio_request(&mut target)
                                .unwrap_err();
                            let local = executor.try_take_response(&mut target).unwrap_err();
                            assert_eq!(local.code, McpErrorCode::RequestCancelled);
                            error
                        };
                        assert_eq!(client.peek_next_request_id(), before);
                        assert!(!client.is_initialized());
                        assert!(owner.cleanly_settled());
                        let evidence = StdioInterruptedRequest::from_error(&error).unwrap();
                        assert_eq!(evidence.generation, 1);
                        assert_eq!(evidence.process_exit, owner.restartable_exit());
                        let cancellation = McpRequestCancellation::new();
                        let observed = owner
                            .next_subscription_event_with_cx(&cx, &cancellation)
                            .await
                            .unwrap_err();
                        let StdioRestartError::Subscription(loss) = observed else {
                            panic!("expected subscription loss, got {observed:?}");
                        };
                        // The executor elected the listener terminal before
                        // the owner could probe the child.
                        let sibling = StdioInterruptedRequest::from_error(&loss).unwrap();
                        assert_eq!(sibling.generation, evidence.generation);
                        assert_eq!(sibling.process_exit, None);
                        assert_eq!(fixture.count("list"), 0);
                        if live {
                            assert!(evidence.process_exit.is_none());
                            assert!(matches!(
                                owner.recover(&cx, &cancellation).await,
                                Err(StdioRestartError::NotRestartable)
                            ));
                            assert_eq!(fixture.count("start"), 1);
                            assert_eq!(fixture.count("listen"), 1);
                        } else {
                            assert_eq!(evidence.process_exit.unwrap().code, Some(23));
                            let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                            let restored = recovery.catalog_subscription.unwrap();
                            assert_eq!(restored.previous_subscription_id, old);
                            assert_ne!(restored.subscription_id, old);
                            assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                            assert_eq!(fixture.count("discovery"), 2);
                            assert_eq!(fixture.count("listen"), 2);
                            assert_eq!(fixture.count("list"), 1);
                        }
                        assert_eq!(fixture.count(if live { "held" } else { "effect" }), 1);
                        assert_eq!(fixture.count("cancel"), 0);
                        owner.close_with_cx(&cx).await.unwrap();
                    }
                }
            });
    }

    #[test]
    fn supervised_stdio_blocking_write_publishes_uncertainty_before_cleanup() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for live in [false, true] {
                    let fixture = Fixture::new();
                    let mode = if live { "held-live-stdin" } else { "effect" };
                    let mut owner = fixture.connect(&cx, mode, quick_policy(2)).await;
                    let (executor, mut sibling) =
                        tool_then_disconnect(&cx, &mut owner, &fixture, live).await;
                    let cancellation = McpRequestCancellation::new();
                    let mut committed = false;
                    let error = owner
                        .client_mut()
                        .unwrap()
                        .request_core_with_cancellation(
                            &cx,
                            &cancellation,
                            "tools/list",
                            json!({}),
                            |_| committed = true,
                        )
                        .unwrap_err();
                    assert!(!committed);
                    assert!(owner.cleanly_settled());
                    let evidence = StdioInterruptedRequest::from_error(&error).unwrap();
                    assert_eq!(evidence.generation, 1);
                    assert_eq!(evidence.process_exit, owner.restartable_exit());
                    let pending = executor.try_take_response(&mut sibling).unwrap_err();
                    assert_eq!(pending.data, error.data);
                    assert_eq!(fixture.count("list"), 0);
                    if live {
                        assert!(evidence.process_exit.is_none());
                        assert!(matches!(
                            owner.recover(&cx, &cancellation).await,
                            Err(StdioRestartError::NotRestartable)
                        ));
                        assert_eq!(fixture.count("start"), 1);
                    } else {
                        assert_eq!(evidence.process_exit.unwrap().code, Some(23));
                        let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                        assert_eq!(recovery.generation, 2);
                        assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                        assert_eq!(fixture.count("list"), 1);
                    }
                    assert_eq!(fixture.count(if live { "held" } else { "effect" }), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_blocking_cancel_keeps_local_outcome_on_control_disconnect() {
        use crate::RequestTimeoutSource;
        use fastmcp_protocol::{JsonRpcMessage, JsonRpcRequest};

        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for timeout in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                    let client = owner.client_mut().unwrap();
                    let executor = client.multiplexed_stdio_executor().unwrap();
                    let mut sibling = executor
                        .execute(
                            &cx,
                            "tools/call",
                            Some(json!({"name": "held", "arguments": {}})),
                        )
                        .unwrap();
                    // Hold the blocking waiter across a real committed write
                    // so its outcome can be checked separately from the send.
                    let next = client.next_request_id().unwrap();
                    let id = RequestId::Number(i64::try_from(next).unwrap());
                    let params = client
                        .prepare_request_parameters(json!({"name": "effect", "arguments": {}}))
                        .unwrap();
                    let mut waiter = client.responses.register(id.clone()).unwrap();
                    let request = JsonRpcRequest::new("tools/call", Some(params), id.clone());
                    client
                        .send_to_server(&JsonRpcMessage::Request(request))
                        .unwrap();
                    wait_for_exit(&mut owner, &cx).await;
                    let client = owner.client_mut().unwrap();
                    if timeout {
                        let source = RequestTimeoutSource::Idle;
                        let error = client.timeout_committed_request(&id, source);
                        assert_eq!(error.data, Some(json!({"timeoutSource": "idle"})));
                        let local = waiter.try_response().unwrap_err();
                        assert_eq!(local.code, error.code);
                        assert_eq!(local.data, error.data);
                    } else {
                        let error = client.cancel_request(id, None).unwrap_err();
                        let evidence = StdioInterruptedRequest::from_error(&error).unwrap();
                        assert_eq!(evidence.process_exit.unwrap().code, Some(23));
                        let local = waiter.try_response().unwrap_err();
                        assert_eq!(local.code, McpErrorCode::RequestCancelled);
                    }
                    assert!(owner.cleanly_settled());
                    let lost = executor.try_take_response(&mut sibling).unwrap_err();
                    let interrupted = StdioInterruptedRequest::from_error(&lost).unwrap();
                    assert_eq!(interrupted.generation, 1);
                    assert_eq!(interrupted.process_exit.unwrap().code, Some(23));
                    assert_eq!(owner.restartable_exit(), interrupted.process_exit);
                    let recovery = owner
                        .recover(&cx, &McpRequestCancellation::new())
                        .await
                        .unwrap();
                    assert_eq!(recovery.generation, 2);
                    assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                    assert_eq!(fixture.count("held"), 1);
                    assert_eq!(fixture.count("effect"), 1);
                    assert_eq!(fixture.count("list"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_reverse_reply_disconnect_requires_natural_exit() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in ["reverse-exit", "reverse-live-stdin"] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, mode, quick_policy(2)).await;
                    let (executor, mut effect) = issue_effect(&mut owner, &cx);
                    if mode == "reverse-exit" {
                        wait_for_exit(&mut owner, &cx).await;
                    } else {
                        wait_for_closed_stdin(&cx, &fixture, &mut owner).await;
                    }
                    // One turn reads the server request. Its reply must fail
                    // on write, without another turn to observe EOF.
                    let error = owner
                        .client_mut()
                        .unwrap()
                        .drive_multiplexed_stdio(&cx)
                        .unwrap_err();
                    let evidence = StdioInterruptedRequest::from_error(&error).unwrap();
                    let old_error = executor.try_take_response(&mut effect).unwrap_err();
                    assert_eq!(
                        StdioInterruptedRequest::from_error(&old_error),
                        Some(evidence)
                    );
                    assert_eq!(evidence.generation, 1);
                    assert_eq!(owner.restartable_exit(), evidence.process_exit);
                    assert!(owner.cleanly_settled());
                    let cancellation = McpRequestCancellation::new();
                    if mode == "reverse-exit" {
                        assert_eq!(evidence.process_exit.unwrap().code, Some(23));
                        let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                        assert_eq!(recovery.generation, 2);
                        assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                        assert_eq!(fixture.count("list"), 1);
                    } else {
                        assert!(evidence.process_exit.is_none());
                        assert!(matches!(
                            owner.recover(&cx, &cancellation).await,
                            Err(StdioRestartError::NotRestartable)
                        ));
                        assert_eq!(fixture.count("start"), 1);
                    }
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_expired_listener_survives_control_loss_without_restoration() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "listen-exit", quick_policy(2)).await;
                let cancellation = McpRequestCancellation::new();
                let executor = owner.client().multiplexed_stdio_executor().unwrap();
                let mut sibling = executor
                    .execute(
                        &cx,
                        "tools/call",
                        Some(json!({"name": "held", "arguments": {}})),
                    )
                    .unwrap();
                let bound = Duration::from_millis(1);
                owner
                    .open_subscriptions_listener(
                        &cx,
                        &cancellation,
                        catalog_filter(),
                        SubscriptionTimeoutPolicy::new(bound, bound).unwrap(),
                    )
                    .await
                    .unwrap();
                let deadline = executor.next_pending_deadline().unwrap();
                wait_for_exit(&mut owner, &cx).await;
                while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                    asupersync::time::sleep(cx.now(), remaining).await;
                }

                // The first poll selects the deadline and hits the broken
                // pipe. Only the sibling should observe an interrupted RPC.
                let Err(StdioRestartError::Subscription(error)) = owner
                    .next_subscription_event_with_cx(&cx, &cancellation)
                    .await
                else {
                    panic!("the listener must report its own deadline");
                };
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert_eq!(error.data, Some(json!({"timeoutSource": "absolute"})));
                assert!(owner.client().live_catalog_subscription.is_none());
                assert!(owner.catalog_subscription.is_none());
                let loss = executor.try_take_response(&mut sibling).unwrap_err();
                let interruption = StdioInterruptedRequest::from_error(&loss).unwrap();
                assert_eq!(interruption.generation, 1);
                assert!(owner.cleanly_settled());
                assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                let recovery = owner.recover(&cx, &cancellation).await.unwrap();
                assert!(recovery.catalog_subscription.is_none());
                assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                assert_eq!(fixture.count("listen"), 1);
                assert_eq!(fixture.count("held"), 1);
                assert_eq!(fixture.count("cancel"), 0);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_dropped_control_preserves_expired_waiter_and_live_sibling_evidence() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                let client = owner.client_mut().unwrap();
                client
                    .set_request_timeout_policy(RequestTimeoutPolicy::default())
                    .unwrap();
                let executor = client.multiplexed_stdio_executor().unwrap();
                let held = json!({"name": "held", "arguments": {}});
                let idle = Duration::from_secs(10);
                let policy = RequestTimeoutPolicy::new(idle, Duration::from_secs(20)).unwrap();
                let mut timed = executor
                    .execute_with_timeout_policy(&cx, "tools/call", Some(held.clone()), policy)
                    .unwrap();
                let at = executor.next_pending_deadline().unwrap();
                let mut live = executor.execute(&cx, "tools/call", Some(held)).unwrap();
                let (_, abandoned) = issue_effect(&mut owner, &cx);
                wait_for_exit(&mut owner, &cx).await;
                drop(abandoned);

                // Service exactly at the first owner's idle deadline. Only
                // the executor sees the broken pipe until the client polls.
                let loss = executor.service_at(&cx, at).unwrap_err();
                let interruption = StdioInterruptedRequest::from_error(&loss).unwrap();
                assert_eq!(interruption.generation, 1);
                assert!(interruption.process_exit.is_none());
                let timeout = owner
                    .client_mut()
                    .unwrap()
                    .wait_multiplexed_request(&cx, &mut timed)
                    .unwrap_err();
                assert_eq!(timeout.code, McpErrorCode::RequestCancelled);
                assert_eq!(timeout.data, Some(json!({"timeoutSource": "idle"})));
                let sibling = executor.try_take_response(&mut live).unwrap_err();
                assert_eq!(
                    StdioInterruptedRequest::from_error(&sibling),
                    Some(interruption)
                );
                assert!(owner.cleanly_settled());
                assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                let recovery = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovery.generation, 2);
                assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                assert_eq!(fixture.count("held"), 2);
                assert_eq!(fixture.count("effect"), 1);
                assert_eq!(fixture.count("cancel"), 0);
                assert_eq!(fixture.count("list"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_wait_reports_deadline_when_its_own_control_disconnects() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                let client = owner.client_mut().unwrap();
                let executor = client.multiplexed_stdio_executor().unwrap();
                let mut sibling = executor
                    .execute(
                        &cx,
                        "tools/call",
                        Some(json!({"name": "held", "arguments": {}})),
                    )
                    .unwrap();
                let bound = Duration::from_millis(1);
                let mut timed = executor
                    .execute_with_timeout_policy(
                        &cx,
                        "tools/call",
                        Some(json!({"name": "effect", "arguments": {}})),
                        RequestTimeoutPolicy::new(bound, bound).unwrap(),
                    )
                    .unwrap();
                let deadline = executor.next_pending_deadline().unwrap();
                wait_for_exit(&mut owner, &cx).await;
                // Keep the executor idle until both facts hold. This wait
                // itself must select expiry and encounter the broken pipe.
                while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                    asupersync::time::sleep(cx.now(), remaining).await;
                }
                let timeout = owner
                    .client_mut()
                    .unwrap()
                    .wait_multiplexed_request(&cx, &mut timed)
                    .unwrap_err();
                assert_eq!(timeout.code, McpErrorCode::RequestCancelled);
                assert_eq!(timeout.data, Some(json!({"timeoutSource": "absolute"})));
                let consumed = executor.try_take_response(&mut timed).unwrap_err();
                assert_eq!(consumed.code, McpErrorCode::InvalidRequest);
                let lost = executor.try_take_response(&mut sibling).unwrap_err();
                let interruption = StdioInterruptedRequest::from_error(&lost).unwrap();
                assert_eq!(interruption.generation, 1);
                assert!(interruption.process_exit.is_none());
                assert!(owner.cleanly_settled());
                assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                assert_eq!(fixture.count("held"), 1);
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_async_wait_reports_deadline_when_its_own_control_disconnects() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for typed in [false, true] {
                    let fixture = Fixture::new();
                    let mut owner = fixture
                        .connect(&cx, "held-live-stdin", quick_policy(2))
                        .await;
                    let _listener = open_catalog(&mut owner, &cx).await;
                    let cancellation = McpRequestCancellation::new();
                    let client = owner.client_mut().unwrap();
                    let idle = Duration::from_millis(250);
                    let policy = RequestTimeoutPolicy::new(idle, Duration::from_secs(2)).unwrap();
                    client.set_request_timeout_policy(policy).unwrap();
                    let params = json!({"name": "held", "arguments": {}});
                    let timeout = if typed {
                        client
                            .request_core_with_cx(&cx, &cancellation, "tools/call", params)
                            .await
                            .unwrap_err()
                    } else {
                        client
                            .request_with_cx(&cx, "tools/call", Some(params))
                            .await
                            .unwrap_err()
                    };
                    assert_eq!(timeout.code, McpErrorCode::RequestCancelled);
                    assert_eq!(timeout.data, Some(json!({"timeoutSource": "idle"})));
                    assert_eq!(fixture.count("stdin-closed"), 1);
                    assert!(owner.cleanly_settled());
                    let Err(StdioRestartError::Subscription(loss)) = owner
                        .next_subscription_event_with_cx(&cx, &cancellation)
                        .await
                    else {
                        panic!("the listener must observe the write failure");
                    };
                    let interruption = StdioInterruptedRequest::from_error(&loss).unwrap();
                    assert_eq!(interruption.generation, 1);
                    assert!(interruption.process_exit.is_none());
                    assert!(matches!(
                        owner.recover(&cx, &cancellation).await,
                        Err(StdioRestartError::NotRestartable)
                    ));
                    assert_eq!(fixture.count("start"), 1);
                    assert_eq!(fixture.count("held"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_closing_with_a_deferred_control_never_restarts() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                let (_, effect) = issue_effect(&mut owner, &cx);
                wait_for_exit(&mut owner, &cx).await;
                drop(effect);
                let error = owner.close_with_cx(&cx).await.unwrap_err();
                let lost = StdioInterruptedRequest::from_error(&error).unwrap();
                assert_eq!(lost.process_exit, None);
                assert!(owner.client().child_cleanup_complete());
                assert!(owner.restartable_exit().is_none());
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::Closed)
                ));
                assert_eq!(fixture.count("start"), 1);
                assert_eq!(fixture.count("effect"), 1);
            });
    }

    #[test]
    fn supervised_stdio_owner_settles_cloned_send_failure_before_blocking_call() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in ["idle-exit", "live-stdin"] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, mode, quick_policy(2)).await;
                    if mode == "idle-exit" {
                        wait_for_exit(&mut owner, &cx).await;
                    } else {
                        wait_for_closed_stdin(&cx, &fixture, &mut owner).await;
                    }
                    let executor = owner.client().multiplexed_stdio_executor().unwrap();
                    let lost = executor
                        .execute(&cx, "tools/list", Some(json!({})))
                        .unwrap_err();
                    let initial = StdioInterruptedRequest::from_error(&lost).unwrap();
                    assert_eq!(initial.process_exit, None);
                    let before = owner.client().peek_next_request_id();
                    let error = owner.client_mut().unwrap().list_tools().unwrap_err();
                    let observed = StdioInterruptedRequest::from_error(&error).unwrap();
                    assert_eq!(observed.generation, initial.generation);
                    assert_eq!(owner.client().peek_next_request_id(), before);
                    assert!(!owner.client().is_initialized());
                    assert!(owner.cleanly_settled());
                    assert_eq!(fixture.count("list"), 0);
                    let cancellation = McpRequestCancellation::new();
                    if mode == "idle-exit" {
                        assert_eq!(observed.process_exit.unwrap().code, Some(23));
                        assert_eq!(owner.restartable_exit(), observed.process_exit);
                        let fresh = owner.recover(&cx, &cancellation).await.unwrap();
                        assert_eq!(fresh.generation, 2);
                        assert_eq!(fixture.count("list"), 0);
                        assert!(owner.client_mut().unwrap().list_tools().unwrap().is_empty());
                        assert_eq!(fixture.count("list"), 1);
                    } else {
                        assert_eq!(observed, initial);
                        assert!(owner.restartable_exit().is_none());
                        assert!(matches!(
                            owner.recover(&cx, &cancellation).await,
                            Err(StdioRestartError::NotRestartable)
                        ));
                        assert_eq!(fixture.count("start"), 1);
                    }
                    // Later OS evidence belongs to the owner only.
                    let old = executor.execute(&cx, "tools/list", None).unwrap_err();
                    assert_eq!(StdioInterruptedRequest::from_error(&old), Some(initial));
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_listener_send_failure_settles_before_recovery() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "idle-exit", quick_policy(2)).await;
                wait_for_exit(&mut owner, &cx).await;
                let cancellation = McpRequestCancellation::new();
                let error = owner
                    .open_subscriptions_listener(
                        &cx,
                        &cancellation,
                        catalog_filter(),
                        SubscriptionTimeoutPolicy::default(),
                    )
                    .await
                    .unwrap_err();
                let StdioRestartError::Subscription(error) = error else {
                    panic!("expected the failed listen submission");
                };
                let evidence = StdioInterruptedRequest::from_error(&error).unwrap();
                assert_eq!(evidence.process_exit.unwrap().code, Some(23));
                assert_eq!(owner.restartable_exit(), evidence.process_exit);
                assert!(owner.cleanly_settled());
                assert!(owner.catalog_subscription.is_none());
                assert!(owner.client.live_catalog_subscription.is_none());
                let fresh = owner.recover(&cx, &cancellation).await.unwrap();
                assert!(fresh.catalog_subscription().is_none());
                assert_eq!(fixture.count("listen"), 0);
                open_catalog(&mut owner, &cx).await;
                assert_eq!(fixture.count("listen"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_idle_exit_recovers_after_the_first_send_failure() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "idle-exit", quick_policy(2)).await;
                wait_for_exit(&mut owner, &cx).await;
                let error = owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/list",
                        json!({}),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    StdioInterruptedRequest::from_error(&error)
                        .unwrap()
                        .generation,
                    1
                );
                assert_eq!(fixture.count("list"), 0);
                assert!(owner.cleanly_settled());
                assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                let recovery = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!((recovery.previous_generation, recovery.generation), (1, 2));
                assert_eq!(recovery.process_exit.code, Some(23));
                assert_eq!(fixture.count("discovery"), 2);
                assert_eq!(fixture.count("list"), 0, "failed send must not be replayed");
                owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/list",
                        json!({}),
                    )
                    .await
                    .unwrap();
                assert_eq!(fixture.count("list"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_send_failure_publishes_uncertainty_to_existing_handles() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                let (executor, mut request) = issue_effect(&mut owner, &cx);
                wait_for_exit(&mut owner, &cx).await;
                // Observe failure through a cloned public executor, before the
                // connection owner probes the child or drives an inbound frame.
                let send_error = executor
                    .execute(&cx, "tools/list", Some(json!({})))
                    .unwrap_err();
                let send_evidence = StdioInterruptedRequest::from_error(&send_error).unwrap();
                assert_eq!(send_evidence.generation, 1);
                assert_eq!(send_evidence.process_exit, None);
                let old_error = executor.try_take_response(&mut request).unwrap_err();
                assert_eq!(
                    StdioInterruptedRequest::from_error(&old_error),
                    Some(send_evidence)
                );
                assert_eq!(fixture.count("effect"), 1);
                let recovery = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovery.process_exit.code, Some(23));
                assert_eq!(recovery.generation, 2);
                assert_eq!(fixture.count("effect"), 1);
                assert_eq!(fixture.count("start"), 2);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    async fn wait_for_stdin_marker(cx: &Cx, fixture: &Fixture) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while fixture.count("stdin-closed") == 0 {
            assert!(Instant::now() < deadline);
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
        }
    }

    async fn wait_for_closed_stdin(cx: &Cx, fixture: &Fixture, owner: &mut SupervisedStdioClient) {
        wait_for_stdin_marker(cx, fixture).await;
        let child = owner.client.child.as_mut().unwrap();
        assert!(child.try_wait().unwrap().is_none());
    }

    #[test]
    fn supervised_stdio_live_stdin_failure_has_uncertainty_but_cannot_restart() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "live-stdin", quick_policy(2)).await;
                wait_for_closed_stdin(&cx, &fixture, &mut owner).await;
                let error = owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/list",
                        json!({}),
                    )
                    .await
                    .unwrap_err();
                let evidence = StdioInterruptedRequest::from_error(&error).unwrap();
                assert_eq!(evidence.process_exit, None);
                assert!(!error.message.contains("process exited"));
                assert!(owner.cleanly_settled());
                assert!(!owner.client().is_initialized());
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::NotRestartable)
                ));
                assert_eq!(fixture.count("start"), 1);
                assert_eq!(owner.restart_attempts(), 0);
                assert!(owner.client().child_cleanup_complete());
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_retries_proven_replacement_discovery_exit_within_original_cap() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for (policy, attempts) in [
                    (quick_policy(1), 1_u32),
                    (quick_policy(2), 2),
                    (quick_policy(3).with_total_attempt_limit(1).unwrap(), 1),
                    (quick_policy(3).with_total_attempt_limit(2).unwrap(), 2),
                ] {
                    let fixture = Fixture::new();
                    let mut owner = fixture
                        .connect(&cx, "recover-discovery-crash", policy)
                        .await;
                    let _ = crash(&mut owner, &cx).await;
                    let token = McpRequestCancellation::new();
                    let deadline = Instant::now() + Duration::from_secs(2);
                    {
                        let mut recovery = Box::pin(owner.recover(&cx, &token));
                        loop {
                            poll_fn(|task_cx| {
                                assert!(recovery.as_mut().poll(task_cx).is_pending());
                                Poll::Ready(())
                            })
                            .await;
                            if fixture.count("discovery-crash-wait") == 1 {
                                break;
                            }
                            assert!(Instant::now() < deadline);
                            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
                        }
                    }
                    let original_deadline = owner.recovery.as_ref().unwrap().deadline;
                    assert_eq!(owner.restart_attempts(), 1);
                    std::fs::write(&fixture.gate, b"exit").unwrap();
                    wait_for_exit(&mut owner, &cx).await;
                    let result = owner.recover(&cx, &McpRequestCancellation::new()).await;
                    if attempts == 1 {
                        assert!(matches!(result, Err(StdioRestartError::AttemptsExhausted)));
                        assert_eq!(owner.generation(), 1);
                        assert_eq!(owner.recovery.as_ref().unwrap().deadline, original_deadline);
                        assert_eq!(fixture.count("start"), 2);
                    } else {
                        let recovery = result.unwrap();
                        assert_eq!(recovery.attempts, 2);
                        assert_eq!((recovery.previous_generation, recovery.generation), (1, 2));
                        assert_eq!(fixture.count("start"), 3);
                        assert_eq!(fixture.count("discovery"), 3);
                        owner
                            .client_mut()
                            .unwrap()
                            .request_core_with_cx(
                                &cx,
                                &McpRequestCancellation::new(),
                                "tools/list",
                                json!({}),
                            )
                            .await
                            .unwrap();
                    }
                    assert_eq!(owner.restart_attempts(), u64::from(attempts));
                    assert_eq!(fixture.count("effect"), 1);
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_replacement_discovery_protocol_failures_are_not_retried() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for mode in ["recover-discovery-malformed", "recover-discovery-rejected"] {
                    let fixture = Fixture::new();
                    let mut owner = fixture.connect(&cx, mode, quick_policy(3)).await;
                    let _ = crash(&mut owner, &cx).await;
                    assert!(matches!(
                        owner.recover(&cx, &McpRequestCancellation::new()).await,
                        Err(StdioRestartError::Connection(_))
                    ));
                    assert_eq!(owner.generation(), 1);
                    assert_eq!(owner.restart_attempts(), 1);
                    assert_eq!(fixture.count("start"), 2);
                    assert!(owner.client().child_cleanup_complete());
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_crash_loop_cap_survives_successful_discovery() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(1)).await;
                let _ = crash(&mut owner, &cx).await;
                owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                let _ = crash(&mut owner, &cx).await;
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::AttemptsExhausted)
                ));
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::AttemptsExhausted)
                ));
                assert_eq!(owner.generation(), 2);
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(fixture.count("start"), 2);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_total_attempt_limit_survives_expired_rolling_windows() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                for total_limit in [None, Some(1)] {
                    let fixture = Fixture::new();
                    let policy = match total_limit {
                        Some(limit) => quick_policy(1).with_total_attempt_limit(limit).unwrap(),
                        None => quick_policy(1),
                    };
                    let mut owner = fixture.connect(&cx, "effect", policy).await;
                    let _ = crash(&mut owner, &cx).await;
                    owner
                        .recover(&cx, &McpRequestCancellation::new())
                        .await
                        .unwrap();
                    assert_eq!(owner.restart_attempts(), 1);
                    assert_eq!(owner.attempts.len(), 1);
                    // Age only the rolling timestamp. Real replacement, discovery,
                    // and subsequent exit still run through the public owner.
                    *owner.attempts.front_mut().unwrap() = Instant::now()
                        .checked_sub(policy.window() + Duration::from_millis(1))
                        .unwrap();
                    let _ = crash(&mut owner, &cx).await;
                    assert_eq!(owner.restartable_exit().unwrap().code, Some(23));
                    let recovery = owner.recover(&cx, &McpRequestCancellation::new()).await;
                    if total_limit.is_some() {
                        assert!(matches!(
                            recovery,
                            Err(StdioRestartError::AttemptsExhausted)
                        ));
                        assert!(owner.attempts.is_empty(), "the rolling limit has expired");
                        assert_eq!(owner.restart_attempts(), 1);
                        assert_eq!(owner.generation(), 2);
                        assert_eq!(fixture.count("start"), 2);
                        assert!(
                            owner.restartable_exit().is_none(),
                            "exhaustion opens the circuit"
                        );
                        assert!(matches!(
                            owner.recover(&cx, &McpRequestCancellation::new()).await,
                            Err(StdioRestartError::AttemptsExhausted)
                        ));
                    } else {
                        let recovery = recovery.unwrap();
                        assert_eq!((recovery.previous_generation, recovery.generation), (2, 3));
                        assert_eq!(owner.restart_attempts(), 2);
                        assert_eq!(owner.attempts.len(), 1);
                        assert_eq!(fixture.count("start"), 3);
                    }
                    assert_eq!(fixture.count("effect"), 2, "recovery never replays effects");
                    owner.close_with_cx(&cx).await.unwrap();
                }
            });
    }

    #[test]
    fn supervised_stdio_replacement_uses_the_frozen_executable_path() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let executable = fixture.directory.join("server");
                std::os::unix::fs::symlink("/bin/sh", &executable).unwrap();
                let mut owner = fixture
                    .builder("effect")
                    .connect_supervised_stdio_with_cx(
                        &cx,
                        "./server",
                        &["-c", PEER],
                        quick_policy(2),
                    )
                    .await
                    .unwrap();
                let _ = crash(&mut owner, &cx).await;
                // Preserve the original fixture while changing the configured
                // relative path. Recovery must use the initially resolved path.
                std::fs::rename(&executable, fixture.directory.join("original-server")).unwrap();
                std::os::unix::fs::symlink("/bin/false", &executable).unwrap();
                owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(owner.generation(), 2);
                assert_eq!(fixture.count("start"), 2);
                assert_eq!(fixture.count("discovery"), 2);
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_cancelled_and_dropped_backoff_never_spawns_or_resets_window() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let policy = StdioRestartPolicy::new(
                    2,
                    Duration::from_secs(3),
                    Duration::from_millis(200),
                    Duration::from_millis(200),
                )
                .unwrap();
                let mut owner = fixture.connect(&cx, "effect", policy).await;
                let _ = crash(&mut owner, &cx).await;
                let cancelled = McpRequestCancellation::new();
                cancelled.cancel();
                assert!(matches!(
                    owner.recover(&cx, &cancelled).await,
                    Err(StdioRestartError::Cancelled)
                ));
                let deadline = owner.recovery.as_ref().unwrap().deadline;
                let token = McpRequestCancellation::new();
                {
                    let mut recovery = Box::pin(owner.recover(&cx, &token));
                    poll_fn(|task_cx| {
                        assert!(recovery.as_mut().poll(task_cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                }
                assert_eq!(owner.recovery.as_ref().unwrap().deadline, deadline);
                assert_eq!(owner.restart_attempts(), 0);
                assert_eq!(fixture.count("start"), 1);
                let token = McpRequestCancellation::new();
                let mut recovery = Box::pin(owner.recover(&cx, &token));
                poll_fn(|task_cx| {
                    assert!(recovery.as_mut().poll(task_cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                token.cancel();
                assert!(matches!(recovery.await, Err(StdioRestartError::Cancelled)));
                assert_eq!(owner.recovery.as_ref().unwrap().deadline, deadline);
                assert_eq!(owner.restart_attempts(), 0);
                assert_eq!(fixture.count("start"), 1);
                owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(fixture.count("start"), 2);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_cancelled_incident_expires_without_a_new_spawn() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                // Startup receives its own window; make the short recovery limit
                // effective only after the real initial connection has completed.
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                owner.policy = StdioRestartPolicy::new(
                    2,
                    Duration::from_millis(40),
                    Duration::from_millis(30),
                    Duration::from_millis(30),
                )
                .unwrap();
                let _ = crash(&mut owner, &cx).await;
                let cancelled = McpRequestCancellation::new();
                cancelled.cancel();
                assert!(matches!(
                    owner.recover(&cx, &cancelled).await,
                    Err(StdioRestartError::Cancelled)
                ));
                asupersync::time::sleep(cx.now(), Duration::from_millis(60)).await;
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::WindowExpired)
                ));
                assert_eq!(owner.restart_attempts(), 0);
                assert_eq!(fixture.count("start"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_dropped_discovery_retains_child_and_attempt() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let policy = quick_policy(2).with_total_attempt_limit(1).unwrap();
                let mut owner = fixture.connect(&cx, "gated", policy).await;
                let _ = crash(&mut owner, &cx).await;
                let token = McpRequestCancellation::new();
                let deadline = Instant::now() + Duration::from_secs(2);
                {
                    let mut recovery = Box::pin(owner.recover(&cx, &token));
                    loop {
                        poll_fn(|task_cx| {
                            assert!(recovery.as_mut().poll(task_cx).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        if fixture.count("discovery") == 2 {
                            break;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "replacement discovery never began"
                        );
                        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
                    }
                }
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(owner.generation(), 1);
                assert!(owner.restartable_exit().is_none());
                assert!(owner.client.child.is_some());
                assert!(matches!(
                    owner.client_mut(),
                    Err(StdioRestartError::RecoveryInProgress)
                ));
                std::fs::write(&fixture.gate, b"continue").unwrap();
                owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(owner.generation(), 2);
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(fixture.count("start"), 2);
                assert_eq!(
                    fixture.count("discovery"),
                    2,
                    "retained handshake must not send discovery twice"
                );
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_malformed_exit_is_not_a_restartable_crash() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "malformed", quick_policy(2)).await;
                let (_, _, error) = crash(&mut owner, &cx).await;
                assert!(StdioInterruptedRequest::from_error(&error).is_none());
                assert!(owner.restartable_exit().is_none());
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::NotRestartable)
                ));
                assert_eq!(fixture.count("start"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_live_eof_cannot_become_crash_evidence_after_cleanup() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "live-eof", quick_policy(2)).await;
                let _request = issue_effect(&mut owner, &cx);
                let deadline = Instant::now() + Duration::from_secs(2);
                while fixture.count("stdout-closed") == 0 {
                    assert!(Instant::now() < deadline);
                    asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
                }
                assert!(
                    owner
                        .client
                        .child
                        .as_mut()
                        .unwrap()
                        .try_wait()
                        .unwrap()
                        .is_none()
                );
                let error = owner
                    .client_mut()
                    .unwrap()
                    .drive_multiplexed_stdio(&cx)
                    .unwrap_err();
                assert!(StdioInterruptedRequest::from_error(&error).is_none());
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::NotRestartable)
                ));
                assert_eq!(fixture.count("start"), 1);
                assert!(owner.client().child_cleanup_complete());
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_cleanup_error_vetoes_replacement() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "effect", quick_policy(2)).await;
                let _ = crash(&mut owner, &cx).await;
                // Inject a retained teardown failure after a real subprocess exit.
                // The same sticky error field is populated by transport/OS cleanup.
                owner.client.cleanup_error =
                    Some(McpError::internal_error("fixture cleanup failure"));
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::Cleanup(_))
                ));
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::Cleanup(_))
                ));
                assert_eq!(owner.restart_attempts(), 0);
                assert_eq!(fixture.count("start"), 1);
                let _ = owner.close_with_cx(&cx).await;
            });
    }

    #[test]
    fn supervised_stdio_application_and_cancellation_errors_do_not_spawn() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "application", quick_policy(2)).await;
                let error = owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/call",
                        json!({"name":"effect","arguments":{}}),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::InvalidParams);
                assert!(StdioInterruptedRequest::from_error(&error).is_none());
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::NotRestartable)
                ));
                let cancelled = McpRequestCancellation::new();
                cancelled.cancel();
                let error = owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(&cx, &cancelled, "tools/list", json!({}))
                    .await
                    .unwrap_err();
                assert_eq!(error.code, McpErrorCode::RequestCancelled);
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::NotRestartable)
                ));
                assert_eq!(fixture.count("start"), 1);
                assert_eq!(fixture.count("list"), 0);
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_forged_exit_metadata_never_authorizes_a_gap_or_restart() {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let cx = Cx::current().unwrap();
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, "forged-exit", quick_policy(2)).await;
                let error = owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/call",
                        json!({"name":"effect","arguments":{}}),
                    )
                    .await
                    .unwrap_err();
                let forged = StdioInterruptedRequest::from_error(&error).unwrap();
                assert_eq!(forged.generation, owner.generation());
                assert_eq!(forged.process_exit.unwrap().code, Some(23));
                assert!(owner.restartable_exit().is_none());
                assert!(
                    owner
                        .client
                        .child
                        .as_mut()
                        .unwrap()
                        .try_wait()
                        .unwrap()
                        .is_none()
                );
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::NotRestartable)
                ));
                assert_eq!(owner.restart_attempts(), 0);
                assert_eq!(fixture.count("start"), 1);
                owner
                    .client_mut()
                    .unwrap()
                    .request_core_with_cx(
                        &cx,
                        &McpRequestCancellation::new(),
                        "tools/list",
                        json!({}),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    fixture.count("list"),
                    1,
                    "the original connection remains usable"
                );
                owner.close_with_cx(&cx).await.unwrap();
            });
    }

    #[test]
    fn supervised_stdio_launch_rejects_invalid_or_oversized_inputs() {
        let builder = ClientBuilder::new().working_dir(".");
        let mut args = vec![""; 1024];
        assert!(validate_arguments(&builder, "review", &args).is_ok());
        args.push("");
        let error = validate_arguments(&builder, "review", &args).unwrap_err();
        assert_eq!(error.code, McpErrorCode::InvalidParams);

        let limit = "a".repeat(1024 * 1024);
        assert!(validate_arguments(&builder, "review", &[&limit]).is_ok());
        assert!(validate_arguments(&builder, "review", &[&limit, "x"]).is_err());
        assert!(validate_arguments(&builder, &limit[..16 * 1024], &[]).is_ok());
        assert!(validate_arguments(&builder, &limit[..=(16 * 1024)], &[]).is_err());
        assert!(validate_arguments(&builder, " ", &[]).is_err());
        assert!(validate_arguments(&builder, "review", &["private\0arg"]).is_err());
        assert!(validate_arguments(&builder.working_dir(""), "review", &[]).is_err());
    }

    #[test]
    fn supervised_stdio_policy_and_era_admission_are_bounded() {
        assert!(
            StdioRestartPolicy::default()
                .total_attempt_limit()
                .is_none()
        );
        assert!(quick_policy(1).total_attempt_limit().is_none());
        assert!(quick_policy(1).with_total_attempt_limit(0).is_err());
        assert_eq!(
            quick_policy(1)
                .with_total_attempt_limit(u64::MAX)
                .unwrap()
                .total_attempt_limit(),
            Some(u64::MAX)
        );
        assert!(
            StdioRestartPolicy::new(
                0,
                Duration::from_secs(1),
                Duration::from_millis(1),
                Duration::from_millis(1)
            )
            .is_err()
        );
        assert!(
            StdioRestartPolicy::new(
                9,
                Duration::from_secs(1),
                Duration::from_millis(1),
                Duration::from_millis(1)
            )
            .is_err()
        );
        assert!(
            StdioRestartPolicy::new(
                1,
                Duration::from_secs(301),
                Duration::from_millis(1),
                Duration::from_millis(1)
            )
            .is_err()
        );
        for policy in [ProtocolPolicy::Auto, ProtocolPolicy::LegacyOnly] {
            let builder = ClientBuilder::new().protocol_plan(ClientProtocolPlan::stdio(policy));
            #[cfg(feature = "legacy-2024-11-05")]
            assert!(builder.freeze_stdio_restart("sh").is_ok());
            #[cfg(not(feature = "legacy-2024-11-05"))]
            assert!(builder.freeze_stdio_restart("sh").is_err());
        }
        let policy = quick_policy(3);
        for attempt in 0..10 {
            let delay = jittered_delay(policy, attempt, 123, 456);
            assert_eq!(delay, jittered_delay(policy, attempt, 123, 456));
            assert!(!delay.is_zero());
            assert!(delay <= policy.max_backoff());
        }
    }
}
