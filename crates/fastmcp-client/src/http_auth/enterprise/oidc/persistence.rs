//! Restore-fenced custody for enterprise OIDC browser and code handoffs.
//!
//! Preparation commits protected challenges before any browser effect. A
//! one-use CAS burns launch ownership before the external adapter is invoked;
//! only its independently verified signature can commit AwaitingCallback.
//! Successful callback admission commits protected CodeReady for exact-revision
//! restart recovery. Native redemption consumes that revision before any POST.
//!
//! Interrupted launch attempts are permanently non-resumable, including when a
//! cancelled caller cannot finish terminal cleanup. No launch or token request
//! is retried on ambiguous dispatch. The embedding still supplies qualified
//! envelope/blob/restore providers, browser captured-wire qualification, bounded
//! record cleanup and trusted current wall-clock samples after restart.

use std::fmt;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::security::SecretString;
use asupersync::time::Sleep;
use asupersync::types::Time;
use fastmcp_core::persistent::{
    BoundedPlaintext, PersistentBlobRevision, PersistentBlobStore, PersistentEnvelopeError,
};
use fastmcp_core::restore::RestoreError;
use fastmcp_core::runtime::{CallerContextFuture, ProcessBoundToken, ProcessGenerationGuard};

use super::super::identity::{
    EnterpriseIdentitySnapshotKey, EnterpriseOidcSubjectType, profile_digest,
};
use super::browser::{
    EnterpriseIdentityAssertionBackend, MAX_BROWSER_SESSION_BYTES, OidcBrowserAuthorizationLaunch,
    OidcBrowserConfiguration, OidcBrowserError, OidcBrowserFlowBinding, OidcBrowserLaunchOutcome,
    OidcBrowserRequestBinding, OidcVerifiedBrowserLaunch, validate_session,
};
use super::{
    ConfiguredTenant, MAX_FIELD_BYTES, MAX_FLOW_LIFETIME, OidcCallbackOutcome,
    OidcCodeFlowConfiguration, OidcCodeFlowError, OidcCodeGrant, PreparedOidcAuthorization, digest,
    live, vschar,
};

#[cfg(test)]
pub(in crate::http_auth::enterprise) mod tests;

// V1 records did not require a verified browser launch. They cannot be resumed
// into the operational browser-backed path.
const PREFIX: &[u8] = b"FMCPOIDCFLOW\0\x02";
const PENDING: u8 = 1;
const CONSUMED: u8 = 2;
const CODE_READY: u8 = 3;
const AWAITING_CALLBACK: u8 = 4;
const CHALLENGE_BYTES: usize = 43;
const BROWSER_BINDING_BYTES: usize = 8 + 32 + 12 + 2 + MAX_BROWSER_SESSION_BYTES;
const REVISION_BYTES: usize = 98;
const LAUNCH_RECORD_BYTES: usize = REVISION_BYTES + 8 + 32 + 32 + 32;
const RECORD_BYTES: usize =
    PREFIX.len() + 1 + 32 + 1 + 24 + 64 + 3 * CHALLENGE_BYTES + BROWSER_BINDING_BYTES;
const AWAITING_RECORD_BYTES: usize = RECORD_BYTES + LAUNCH_RECORD_BYTES;
const MAX_RECORD_ALLOCATION: usize = 2 * AWAITING_RECORD_BYTES;
const CODE_RECORD_FIXED_BYTES: usize = PREFIX.len()
    + 1
    + 32
    + 36
    + 64
    + 2 * CHALLENGE_BYTES
    + BROWSER_BINDING_BYTES
    + LAUNCH_RECORD_BYTES
    + 32
    + 4;
const MAX_CODE_RECORD_BYTES: usize = CODE_RECORD_FIXED_BYTES + MAX_FIELD_BYTES;
const MAX_CODE_RECORD_ALLOCATION: usize = 2 * MAX_CODE_RECORD_BYTES;
const MAX_BINDING_BYTES: usize = 16 * 1024;

/// Redacted errors never contain protected records, callbacks or provider text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OidcPendingFlowError {
    InvalidConfiguration,
    BindingMismatch,
    InvalidRecord,
    ConsumedOrChanged,
    StoreUnavailable,
    Uncertain,
    ProcessChanged,
    Cancelled,
    TimedOut,
    Expired,
    LaunchRequired,
    LaunchNotCompleted,
    Browser(OidcBrowserError),
    CodeFlow(OidcCodeFlowError),
}

impl fmt::Display for OidcPendingFlowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidConfiguration => "invalid protected OIDC flow configuration",
            Self::BindingMismatch => "protected OIDC flow authority does not match",
            Self::InvalidRecord => "protected OIDC flow record was refused",
            Self::ConsumedOrChanged => "protected OIDC flow was consumed or changed",
            Self::StoreUnavailable => "protected OIDC flow store is unavailable",
            Self::Uncertain => "protected OIDC flow commit is uncertain",
            Self::ProcessChanged => "protected OIDC flow process generation changed",
            Self::Cancelled => "protected OIDC flow operation was cancelled",
            Self::TimedOut => "protected OIDC flow operation exceeded its deadline",
            Self::Expired => "protected OIDC flow expired",
            Self::LaunchRequired => "protected OIDC callback requires a verified browser launch",
            Self::LaunchNotCompleted => "protected OIDC browser launch did not complete",
            Self::Browser(error) => return fmt::Display::fmt(error, formatter),
            Self::CodeFlow(error) => return fmt::Display::fmt(error, formatter),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for OidcPendingFlowError {}

impl From<OidcCodeFlowError> for OidcPendingFlowError {
    fn from(error: OidcCodeFlowError) -> Self {
        Self::CodeFlow(error)
    }
}

impl From<OidcBrowserError> for OidcPendingFlowError {
    fn from(error: OidcBrowserError) -> Self {
        Self::Browser(error)
    }
}

/// Current independent policy, identity snapshot, browser authority and store.
/// Protected bytes cannot select a newer revision or replace any authority.
pub struct OidcPendingFlowStore {
    configuration: OidcCodeFlowConfiguration,
    binding: [u8; 32],
    snapshot: EnterpriseIdentitySnapshotKey,
    store: Arc<PersistentBlobStore>,
    process: ProcessBoundToken,
    browser: Arc<OidcBrowserConfiguration>,
}

impl OidcPendingFlowStore {
    pub fn new(
        configuration: OidcCodeFlowConfiguration,
        snapshot: EnterpriseIdentitySnapshotKey,
        store: Arc<PersistentBlobStore>,
        browser: Arc<OidcBrowserConfiguration>,
    ) -> Result<Self, OidcPendingFlowError> {
        let binding = configuration_binding(&configuration, &snapshot, &browser)?;
        let process = ProcessGenerationGuard::installed()
            .ok_or(OidcPendingFlowError::ProcessChanged)?
            .token();
        process
            .verify()
            .map_err(|_| OidcPendingFlowError::ProcessChanged)?;
        if store.is_quarantined() {
            return Err(OidcPendingFlowError::StoreUnavailable);
        }
        Ok(Self {
            configuration,
            binding,
            snapshot,
            store,
            process,
            browser,
        })
    }

    /// Commits PreparedForLaunch without exposing launch bytes. The embedding
    /// supplies a bounded reference to its already selected browser session.
    /// Store waits consume the original finite lifetime.
    pub async fn prepare(
        &self,
        cx: &Cx,
        now: SystemTime,
        lifetime: Duration,
        browser_session: &str,
        deadline: Time,
    ) -> Result<PersistedOidcAuthorization, OidcPendingFlowError> {
        check_runtime(cx)?;
        validate_session(browser_session)?;
        let clock = FlowClock::new(now);
        let pending = self.configuration.prepare(cx, now, lifetime)?;
        let browser_binding = Arc::new(self.browser.prepare_binding(
            browser_session,
            pending.created_at,
            pending.expires_at,
        )?);
        let custody = self.custody(
            &clock,
            pending.created_at,
            pending.expires_at,
            browser_binding,
            None,
            None,
        )?;
        let record = encode_pending(&pending, self.binding, &custody.browser_binding, None)?;
        let deadline = custody.deadline(cx, deadline)?;
        let revision = self
            .store
            .create(cx, record, deadline)
            .await
            .map_err(store_error)?;
        check_runtime(cx)?;
        custody.check()?;
        Ok(PersistedOidcAuthorization {
            pending,
            revision,
            binding: self.binding,
            custody,
        })
    }

    /// Restores an unattempted PreparedForLaunch or verified AwaitingCallback
    /// from the independently retained exact revision. An interrupted attempt
    /// never resumes, even when its terminal cleanup was cancelled.
    pub async fn resume(
        &self,
        cx: &Cx,
        revision: PersistentBlobRevision,
        now: SystemTime,
        deadline: Time,
    ) -> Result<PersistedOidcAuthorization, OidcPendingFlowError> {
        check_runtime(cx)?;
        self.process
            .verify()
            .map_err(|_| OidcPendingFlowError::ProcessChanged)?;
        let clock = FlowClock::new(now);
        let record = self
            .store
            .read(cx, &revision, deadline)
            .await
            .map_err(store_error)?;
        let (pending, browser_binding, launch) =
            decode_pending(&record, self.binding, &self.configuration)?;
        if let Some(launch) = launch {
            admit_launch_revision(&launch, &revision, 1)?;
            let expected = OidcBrowserAuthorizationLaunch::new(
                &pending,
                &self.browser,
                &browser_binding,
                launch.capability,
                self.binding,
                launch.deadline,
            )?;
            if expected.request_digest() != launch.request_digest
                || launch.target_digest != pending.target_digest
            {
                return Err(OidcPendingFlowError::BindingMismatch);
            }
        }
        let custody = self.custody(
            &clock,
            pending.created_at,
            pending.expires_at,
            Arc::new(browser_binding),
            launch,
            None,
        )?;
        check_runtime(cx)?;
        custody.check()?;
        Ok(PersistedOidcAuthorization {
            pending,
            revision,
            binding: self.binding,
            custody,
        })
    }

    /// Restores CodeReady, including its verified launch and callback receipt
    /// binding, without reserving redemption. The native driver still must win
    /// the one-use consume CAS before serializing a token request or POSTing.
    pub async fn resume_code(
        &self,
        cx: &Cx,
        revision: PersistentBlobRevision,
        now: SystemTime,
        deadline: Time,
    ) -> Result<OidcCodeGrant, OidcPendingFlowError> {
        check_runtime(cx)?;
        self.process
            .verify()
            .map_err(|_| OidcPendingFlowError::ProcessChanged)?;
        let clock = FlowClock::new(now);
        let record = self
            .store
            .read(cx, &revision, deadline)
            .await
            .map_err(store_error)?;
        let (mut grant, flow_created_at, browser_binding, launch, callback_receipt) =
            decode_code_ready(&record, self.binding, &self.configuration)?;
        admit_launch_revision(&launch, &revision, 2)?;
        let expected = self.browser.request_digest(
            &browser_binding,
            self.configuration.authorization_endpoint.as_str(),
            &OidcBrowserRequestBinding {
                capability: launch.capability,
                policy_binding: self.binding,
                deadline: launch.deadline,
                url_digest: grant.launch_url_digest,
                target_digest: launch.target_digest,
                created_at: flow_created_at,
                expires_at: grant.expires_at,
            },
        )?;
        if expected != launch.request_digest {
            return Err(OidcPendingFlowError::BindingMismatch);
        }
        live(grant.created_at, grant.expires_at, clock.now()?)?;
        let custody = self.custody(
            &clock,
            flow_created_at,
            grant.expires_at,
            Arc::new(browser_binding),
            Some(launch),
            Some(callback_receipt),
        )?;
        check_runtime(cx)?;
        custody.check()?;
        grant.persistent_custody = Some(custody);
        grant.pending_redemption = Some(revision);
        Ok(grant)
    }

    fn custody(
        &self,
        clock: &FlowClock,
        created_at: SystemTime,
        expires_at: SystemTime,
        browser_binding: Arc<OidcBrowserFlowBinding>,
        launch: Option<OidcVerifiedBrowserLaunch>,
        callback_receipt: Option<[u8; 32]>,
    ) -> Result<OidcFlowCustodyGuard, OidcPendingFlowError> {
        live(created_at, expires_at, clock.now()?)?;
        self.browser
            .admit_binding(&browser_binding, created_at, expires_at)?;
        let remaining = expires_at
            .duration_since(clock.wall)
            .map_err(|_| OidcPendingFlowError::Expired)?;
        let valid_until = clock
            .monotonic
            .checked_add(remaining)
            .ok_or(OidcPendingFlowError::Expired)?;
        Ok(OidcFlowCustodyGuard {
            store: Arc::clone(&self.store),
            process: self.process,
            snapshot: self.snapshot.clone(),
            binding: self.binding,
            valid_until,
            created_at,
            expires_at,
            browser: Arc::clone(&self.browser),
            browser_binding,
            launch,
            callback_receipt,
            redemption_revision: None,
        })
    }
}

/// A committed or resumed challenge owner. No raw launch getter is exposed:
/// only the admitted external backend receives those bytes after the claim CAS.
/// Retain revision() independently; never select an untrusted store's latest.
pub struct PersistedOidcAuthorization {
    pending: PreparedOidcAuthorization,
    revision: PersistentBlobRevision,
    binding: [u8; 32],
    custody: OidcFlowCustodyGuard,
}

impl PersistedOidcAuthorization {
    pub const fn revision(&self) -> PersistentBlobRevision {
        self.revision
    }
    pub fn expires_at(&self) -> SystemTime {
        self.pending.expires_at()
    }

    /// Performs at most one external browser start across concurrent owners.
    ///
    /// Before invoking the backend, a secret-free attempted marker replaces
    /// PreparedForLaunch. Only the winning live owner can attach its signature.
    /// Unknown, failed, cancelled or crashed attempts cannot relaunch or admit a
    /// callback. Cleanup is best effort after that irreversible marker; there
    /// is no detached cleanup task or fresh cancellation/deadline authority.
    /// A completed receipt commit followed by cancellation attempts terminal
    /// cleanup and releases no revision. Never recover such a write by asking
    /// the backend for its latest revision; resume requires the exact revision
    /// independently retained from a successfully returned owner.
    pub async fn launch(
        self,
        cx: &Cx,
        backend: &dyn EnterpriseIdentityAssertionBackend,
        now: SystemTime,
        deadline: Time,
    ) -> Result<Self, OidcPendingFlowError> {
        let clock = FlowClock::new(now);
        let Self {
            pending,
            revision,
            binding,
            mut custody,
        } = self;
        if custody.launch.is_some() {
            return Err(OidcPendingFlowError::ConsumedOrChanged);
        }
        let deadline = custody.deadline(cx, deadline)?;
        live(pending.created_at, pending.expires_at, clock.now()?)?;
        let caller = browser_caller(cx, deadline)?;
        // No secret remains in a claimed PreparedForLaunch record. Losing the
        // future after this commit can only abandon this authorization flow.
        let claimed = custody
            .store
            .replace(&caller, &revision, attempted_record(binding)?, deadline)
            .await
            .map_err(store_error)?;
        let result = async {
            custody.check()?;
            let admitted = browser_caller(&caller, deadline)?;
            live(pending.created_at, pending.expires_at, clock.now()?)?;
            let request = OidcBrowserAuthorizationLaunch::new(
                &pending,
                &custody.browser,
                &custody.browser_binding,
                claimed,
                binding,
                deadline,
            )?;
            let request_digest = request.request_digest();
            let future = crate::http_auth::caller::with_caller(&admitted, || {
                backend.start(&admitted, request)
            });
            let outcome = custody.run_browser(&admitted, deadline, future).await?;
            let receipt = match outcome {
                OidcBrowserLaunchOutcome::Launched(receipt) => receipt,
                OidcBrowserLaunchOutcome::NotLaunched | OidcBrowserLaunchOutcome::Unknown => {
                    return Err(OidcPendingFlowError::LaunchNotCompleted);
                }
            };
            let receipt_digest =
                custody
                    .browser
                    .verify(receipt, &custody.browser_binding, request_digest)?;
            custody.check()?;
            browser_caller(&caller, deadline)?;
            live(pending.created_at, pending.expires_at, clock.now()?)?;
            Ok::<_, OidcPendingFlowError>(OidcVerifiedBrowserLaunch {
                capability: claimed,
                deadline,
                target_digest: pending.target_digest,
                request_digest,
                receipt_digest,
            })
        }
        .await;
        let launch = match result {
            Ok(launch) => launch,
            Err(error) => {
                let _ = custody.consume(&caller, &claimed, deadline).await;
                return Err(error);
            }
        };
        let record = encode_pending(&pending, binding, &custody.browser_binding, Some(&launch))?;
        let revision = custody
            .store
            .replace(&caller, &claimed, record, deadline)
            .await
            .map_err(store_error)?;
        let admitted = (|| -> Result<(), OidcPendingFlowError> {
            browser_caller(&caller, deadline)?;
            custody.check()?;
            live(pending.created_at, pending.expires_at, clock.now()?)?;
            Ok(())
        })();
        if let Err(error) = admitted {
            let _ = custody.consume(&caller, &revision, deadline).await;
            return Err(error);
        }
        custody.launch = Some(launch);
        Ok(Self {
            pending,
            revision,
            binding,
            custody,
        })
    }

    /// Requires a verified launch and the exact selected browser session before
    /// parsing the callback. Early, mismatched, malformed or denied callbacks
    /// consume the flow. This subset rejects a fast callback race instead of
    /// retaining unparsed bytes in a background waiter.
    ///
    /// A successful callback atomically commits protected CodeReady and its
    /// launch-bound callback receipt before returning the native code owner.
    /// Cancellation observed before admission parses no code and may prevent
    /// terminal cleanup. If cancellation arrives after a successful commit,
    /// the committed CodeReady remains recoverable only by its exact revision;
    /// the old callback revision cannot be admitted again.
    pub async fn admit_callback(
        self,
        cx: &Cx,
        callback_uri: &str,
        browser_session: &str,
        received_at: SystemTime,
        deadline: Time,
    ) -> Result<OidcCallbackOutcome, OidcPendingFlowError> {
        let clock = FlowClock::new(received_at);
        let Self {
            pending,
            revision,
            binding,
            mut custody,
        } = self;
        let deadline = custody.deadline(cx, deadline)?;
        let Some(launch) = custody.launch else {
            custody.consume(cx, &revision, deadline).await?;
            return Err(OidcPendingFlowError::LaunchRequired);
        };
        if validate_session(browser_session).is_err()
            || browser_session != custody.browser_binding.session.as_str()
        {
            custody.consume(cx, &revision, deadline).await?;
            return Err(OidcPendingFlowError::BindingMismatch);
        }
        admit_launch_revision(&launch, &revision, 1)?;
        let flow_created_at = pending.created_at;
        let outcome = pending.admit_callback(callback_uri, received_at);
        let record = match &outcome {
            Ok(OidcCallbackOutcome::Code(grant)) => {
                let callback_receipt = callback_receipt_digest(binding, &launch, grant)?;
                custody.callback_receipt = Some(callback_receipt);
                encode_code_ready(
                    grant,
                    flow_created_at,
                    binding,
                    &custody.browser_binding,
                    &launch,
                    callback_receipt,
                )?
            }
            _ => consumed_record(binding)?,
        };
        let committed = custody
            .store
            .replace(cx, &revision, record, deadline)
            .await
            .map_err(store_error)?;
        check_runtime(cx)?;
        custody.check()?;
        let mut outcome = outcome?;
        if let OidcCallbackOutcome::Code(grant) = &mut outcome {
            live(grant.created_at, grant.expires_at, clock.now()?)?;
            grant.persistent_custody = Some(custody);
            grant.pending_redemption = Some(committed);
        }
        Ok(outcome)
    }

    /// Discards a live prepared or awaiting challenge through the one-use CAS.
    pub async fn discard(self, cx: &Cx, deadline: Time) -> Result<(), OidcPendingFlowError> {
        self.custody.consume(cx, &self.revision, deadline).await
    }
}

/// Retained through native redemption and response admission. Launch/callback
/// receipts cannot be detached from the original snapshot, lifetime or store.
pub(super) struct OidcFlowCustodyGuard {
    store: Arc<PersistentBlobStore>,
    process: ProcessBoundToken,
    snapshot: EnterpriseIdentitySnapshotKey,
    binding: [u8; 32],
    valid_until: Instant,
    created_at: SystemTime,
    expires_at: SystemTime,
    browser: Arc<OidcBrowserConfiguration>,
    browser_binding: Arc<OidcBrowserFlowBinding>,
    launch: Option<OidcVerifiedBrowserLaunch>,
    callback_receipt: Option<[u8; 32]>,
    redemption_revision: Option<PersistentBlobRevision>,
}

impl OidcFlowCustodyGuard {
    pub(super) fn admit_snapshot(
        &self,
        snapshot: Option<&EnterpriseIdentitySnapshotKey>,
    ) -> Result<(), OidcCodeFlowError> {
        self.check()?;
        if snapshot != Some(&self.snapshot)
            || self.launch.is_none()
            || self.callback_receipt.is_none()
        {
            return Err(OidcCodeFlowError::PersistentCustodyUnavailable);
        }
        Ok(())
    }

    pub(super) fn valid_until(&self) -> Instant {
        self.valid_until
    }

    pub(super) fn browser_launch_receipt_digest(&self) -> Option<&[u8; 32]> {
        self.launch.as_ref().map(|launch| &launch.receipt_digest)
    }

    pub(super) fn authorization_callback_receipt_digest(&self) -> Option<&[u8; 32]> {
        self.callback_receipt.as_ref()
    }

    pub(super) fn check(&self) -> Result<(), OidcCodeFlowError> {
        if self.store.is_quarantined()
            || self.process.verify().is_err()
            || self
                .browser
                .admit_binding(&self.browser_binding, self.created_at, self.expires_at)
                .is_err()
        {
            return Err(OidcCodeFlowError::PersistentCustodyUnavailable);
        }
        if Instant::now() >= self.valid_until {
            return Err(OidcCodeFlowError::InvalidLifetime);
        }
        Ok(())
    }

    /// The irreversible code boundary. No bytes reach serialization until the
    /// exact protected revision has become a secret-free consumed record.
    pub(super) async fn claim_code(
        &mut self,
        cx: &Cx,
        revision: &PersistentBlobRevision,
        deadline: Time,
    ) -> Result<(), OidcPendingFlowError> {
        let launch = self
            .launch
            .as_ref()
            .ok_or(OidcPendingFlowError::LaunchRequired)?;
        if self.callback_receipt.is_none() || self.redemption_revision.is_some() {
            return Err(OidcPendingFlowError::InvalidRecord);
        }
        admit_launch_revision(launch, revision, 2)?;
        let deadline = self.deadline(cx, deadline)?;
        let terminal = self
            .store
            .replace(cx, revision, consumed_record(self.binding)?, deadline)
            .await
            .map_err(store_error)?;
        check_runtime(cx)?;
        self.check()?;
        admit_launch_revision(launch, &terminal, 3)?;
        // Only a known successful exact-revision CAS can become assertion
        // evidence. Uncertain outcomes never regain the code or this receipt.
        self.redemption_revision = Some(terminal);
        Ok(())
    }

    /// Ends acquisition only after the sealed native driver has admitted the
    /// response. The resulting guard retains no code, nonce, verifier, session
    /// or temporary credential lease. Signed assertion/exchange deadlines then
    /// govern use; the expired acquisition budget cannot become a new deadline.
    pub(super) fn into_assertion_custody(self) -> Result<OidcAssertionCustody, OidcCodeFlowError> {
        self.check()?;
        let terminal_revision = self
            .redemption_revision
            .ok_or(OidcCodeFlowError::PersistentCustodyUnavailable)?;
        let launch = self
            .launch
            .ok_or(OidcCodeFlowError::PersistentCustodyUnavailable)?;
        let callback_receipt = self
            .callback_receipt
            .ok_or(OidcCodeFlowError::PersistentCustodyUnavailable)?;
        admit_launch_revision(&launch, &terminal_revision, 3)
            .map_err(|_| OidcCodeFlowError::PersistentCustodyUnavailable)?;
        let mut flow = b"fastmcp-oidc-assertion-origin-flow-v1".to_vec();
        flow.extend_from_slice(&terminal_revision.namespace_digest());
        flow.extend_from_slice(&terminal_revision.record_id());
        let flow_id = digest(&flow, MAX_BINDING_BYTES)?;
        let session_digest = digest(
            self.browser_binding.session.as_str().as_bytes(),
            MAX_BROWSER_SESSION_BYTES,
        )?;
        let flow =
            super::super::replay::IdentityAssertionFlowEvidence::new(flow_id, session_digest)
                .map_err(|_| OidcCodeFlowError::PersistentCustodyUnavailable)?;
        Ok(OidcAssertionCustody {
            store: self.store,
            process: self.process,
            snapshot: self.snapshot,
            binding: self.binding,
            terminal_revision,
            launch,
            callback_receipt,
            flow,
        })
    }

    async fn consume(
        &self,
        cx: &Cx,
        revision: &PersistentBlobRevision,
        deadline: Time,
    ) -> Result<(), OidcPendingFlowError> {
        let deadline = self.deadline(cx, deadline)?;
        self.store
            .replace(cx, revision, consumed_record(self.binding)?, deadline)
            .await
            .map_err(store_error)?;
        check_runtime(cx)?;
        self.check()?;
        Ok(())
    }

    fn deadline(&self, cx: &Cx, requested: Time) -> Result<Time, OidcPendingFlowError> {
        self.check()?;
        let caller = check_runtime(cx)?;
        let remaining = self
            .valid_until
            .checked_duration_since(Instant::now())
            .ok_or(OidcPendingFlowError::Expired)?;
        let nanos =
            u64::try_from(remaining.as_nanos()).map_err(|_| OidcPendingFlowError::Expired)?;
        let deadline = requested.min(caller.now().saturating_add_nanos(nanos));
        let deadline = caller
            .budget()
            .deadline
            .map_or(deadline, |limit| limit.min(deadline));
        if caller.now() >= deadline || deadline == Time::MAX {
            return Err(OidcPendingFlowError::TimedOut);
        }
        Ok(deadline)
    }

    async fn run_browser<F: Future<Output = OidcBrowserLaunchOutcome>>(
        &self,
        caller: &Cx,
        deadline: Time,
        future: F,
    ) -> Result<OidcBrowserLaunchOutcome, OidcPendingFlowError> {
        CallerContextFuture::new(caller, async {
            let mut future = std::pin::pin!(future);
            let mut timer = std::pin::pin!(Sleep::new(deadline));
            let (_sender, mut receiver) = oneshot::channel::<()>();
            let mut cancelled = std::pin::pin!(receiver.recv(caller));
            poll_fn(|task| {
                self.check()?;
                browser_caller(caller, deadline)?;
                if cancelled.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Err(OidcPendingFlowError::Cancelled));
                }
                if timer.as_mut().poll(task).is_ready() {
                    browser_caller(caller, deadline)?;
                    return Poll::Ready(Err(OidcPendingFlowError::TimedOut));
                }
                let result = future.as_mut().poll(task);
                self.check()?;
                browser_caller(caller, deadline)?;
                result.map(Ok)
            })
            .await
        })
        .await
    }
}

/// Nonsecret terminal origin retained by the assertion and all derived grants.
/// Historical browser/configuration authority is sealed in the bound digests;
/// reconstruction or policy rotation cannot substitute current configuration.
pub(super) struct OidcAssertionCustody {
    store: Arc<PersistentBlobStore>,
    process: ProcessBoundToken,
    pub(super) snapshot: EnterpriseIdentitySnapshotKey,
    pub(super) binding: [u8; 32],
    pub(super) terminal_revision: PersistentBlobRevision,
    pub(super) launch: OidcVerifiedBrowserLaunch,
    pub(super) callback_receipt: [u8; 32],
    pub(super) flow: super::super::replay::IdentityAssertionFlowEvidence,
}

impl OidcAssertionCustody {
    pub(super) fn check(&self) -> Result<(), OidcCodeFlowError> {
        if self.store.is_quarantined() || self.process.verify().is_err() {
            return Err(OidcCodeFlowError::PersistentCustodyUnavailable);
        }
        Ok(())
    }

    pub(super) fn admit_snapshot(
        &self,
        snapshot: &EnterpriseIdentitySnapshotKey,
    ) -> Result<(), OidcCodeFlowError> {
        self.check()?;
        if snapshot != &self.snapshot {
            return Err(OidcCodeFlowError::PersistentCustodyUnavailable);
        }
        Ok(())
    }
}

struct FlowClock {
    wall: SystemTime,
    monotonic: Instant,
}

impl FlowClock {
    fn new(wall: SystemTime) -> Self {
        Self {
            wall,
            monotonic: Instant::now(),
        }
    }
    fn now(&self) -> Result<SystemTime, OidcPendingFlowError> {
        self.wall
            .checked_add(self.monotonic.elapsed())
            .ok_or(OidcPendingFlowError::Expired)
    }
}

fn check_runtime(cx: &Cx) -> Result<Cx, OidcPendingFlowError> {
    crate::http_auth::caller::with_caller(cx, || {
        let caller = Cx::current().ok_or(OidcPendingFlowError::StoreUnavailable)?;
        if caller.checkpoint().is_err() {
            return Err(OidcPendingFlowError::Cancelled);
        }
        if !caller.capabilities().time {
            return Err(OidcPendingFlowError::StoreUnavailable);
        }
        if caller
            .budget()
            .deadline
            .is_some_and(|limit| caller.now() >= limit)
        {
            return Err(OidcPendingFlowError::TimedOut);
        }
        Ok(caller)
    })
}

fn browser_caller(cx: &Cx, deadline: Time) -> Result<Cx, OidcPendingFlowError> {
    let caller = check_runtime(cx)?;
    let capabilities = caller.capabilities();
    if !capabilities.io || !capabilities.remote || caller.timer_driver().is_none() {
        return Err(OidcPendingFlowError::StoreUnavailable);
    }
    if caller.now() >= deadline || deadline == Time::MAX {
        return Err(OidcPendingFlowError::TimedOut);
    }
    Ok(caller)
}

fn store_error(error: PersistentEnvelopeError) -> OidcPendingFlowError {
    match error {
        PersistentEnvelopeError::Cancelled
        | PersistentEnvelopeError::Restore(RestoreError::Cancelled) => {
            OidcPendingFlowError::Cancelled
        }
        PersistentEnvelopeError::DeadlineExceeded
        | PersistentEnvelopeError::Restore(RestoreError::DeadlineExceeded) => {
            OidcPendingFlowError::TimedOut
        }
        PersistentEnvelopeError::ProcessChanged
        | PersistentEnvelopeError::Restore(RestoreError::ProcessChanged) => {
            OidcPendingFlowError::ProcessChanged
        }
        PersistentEnvelopeError::Conflict => OidcPendingFlowError::ConsumedOrChanged,
        PersistentEnvelopeError::Uncertain => OidcPendingFlowError::Uncertain,
        _ => OidcPendingFlowError::StoreUnavailable,
    }
}

fn configuration_binding(
    configuration: &OidcCodeFlowConfiguration,
    snapshot: &EnterpriseIdentitySnapshotKey,
    browser: &OidcBrowserConfiguration,
) -> Result<[u8; 32], OidcPendingFlowError> {
    let profile = profile_digest(&configuration.profile)
        .map_err(|_| OidcPendingFlowError::InvalidConfiguration)?;
    let mut bytes = b"fastmcp-protected-oidc-pending-v2".to_vec();
    bytes.extend_from_slice(profile.as_bytes());
    bytes.extend_from_slice(&configuration.metadata_digest);
    bytes.extend_from_slice(&configuration.registration_digest);
    for value in [
        configuration.authorization_endpoint.as_str(),
        &configuration.redirect_uri,
        configuration.subject_namespace.issuer(),
        configuration.subject_namespace.sector_host().unwrap_or(""),
    ] {
        append_text(&mut bytes, value)?;
    }
    bytes.push(match configuration.subject_namespace.subject_type() {
        EnterpriseOidcSubjectType::Public => 1,
        EnterpriseOidcSubjectType::Pairwise => 2,
    });
    bytes.extend_from_slice(
        &configuration
            .subject_namespace
            .registration_generation()
            .unwrap_or(0)
            .to_be_bytes(),
    );
    match configuration.subject_namespace.sector_review_digest() {
        Some(review) => {
            bytes.push(1);
            bytes.extend_from_slice(review.as_bytes());
        }
        None => bytes.push(0),
    }
    match &configuration.tenant {
        ConfiguredTenant::SingleTenant => bytes.push(0),
        ConfiguredTenant::Exact(tenant) => {
            bytes.push(1);
            append_text(&mut bytes, tenant)?;
        }
    }
    bytes.push(u8::from(configuration.require_callback_issuer));
    for duration in configuration.response_policy.binding_durations() {
        append_duration(&mut bytes, duration);
    }
    match configuration.maximum_authentication_age {
        None => bytes.push(0),
        Some(age) => {
            bytes.push(1);
            append_duration(&mut bytes, age);
        }
    }
    append_text(&mut bytes, snapshot.id())?;
    bytes.extend_from_slice(&snapshot.generation().to_be_bytes());
    bytes.extend_from_slice(snapshot.digest().as_bytes());
    // Active/previous key-ring membership is deliberately not part of this
    // stable authority binding. Each flow pins its exact key separately.
    bytes.extend_from_slice(browser.stable_binding());
    digest(&bytes, MAX_BINDING_BYTES).map_err(|_| OidcPendingFlowError::InvalidConfiguration)
}

fn append_text(bytes: &mut Vec<u8>, value: &str) -> Result<(), OidcPendingFlowError> {
    if bytes.len().saturating_add(8).saturating_add(value.len()) > MAX_BINDING_BYTES {
        return Err(OidcPendingFlowError::InvalidConfiguration);
    }
    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

fn append_duration(bytes: &mut Vec<u8>, duration: Duration) {
    bytes.extend_from_slice(&duration.as_secs().to_be_bytes());
    bytes.extend_from_slice(&duration.subsec_nanos().to_be_bytes());
}

fn append_time(bytes: &mut Vec<u8>, time: SystemTime) -> Result<(), OidcPendingFlowError> {
    let duration = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    append_duration(bytes, duration);
    Ok(())
}

fn admit_launch_revision(
    launch: &OidcVerifiedBrowserLaunch,
    revision: &PersistentBlobRevision,
    transitions: u64,
) -> Result<(), OidcPendingFlowError> {
    if launch.capability.namespace_digest() != revision.namespace_digest()
        || launch.capability.record_id() != revision.record_id()
        || launch.capability.generation().checked_add(transitions) != Some(revision.generation())
    {
        return Err(OidcPendingFlowError::BindingMismatch);
    }
    Ok(())
}

fn callback_receipt_digest(
    binding: [u8; 32],
    launch: &OidcVerifiedBrowserLaunch,
    grant: &OidcCodeGrant,
) -> Result<[u8; 32], OidcPendingFlowError> {
    let mut bytes = b"fastmcp-oidc-authorization-callback-v1".to_vec();
    bytes.extend_from_slice(&binding);
    bytes.extend_from_slice(&launch.capability.encode());
    bytes.extend_from_slice(&launch.request_digest);
    bytes.extend_from_slice(&launch.receipt_digest);
    bytes.extend_from_slice(&grant.launch_url_digest);
    bytes.extend_from_slice(&grant.callback_digest);
    append_time(&mut bytes, grant.created_at)?;
    append_time(&mut bytes, grant.expires_at)?;
    digest(&bytes, MAX_BINDING_BYTES).map_err(Into::into)
}

fn encode_pending(
    pending: &PreparedOidcAuthorization,
    binding: [u8; 32],
    browser: &OidcBrowserFlowBinding,
    launch: Option<&OidcVerifiedBrowserLaunch>,
) -> Result<BoundedPlaintext, OidcPendingFlowError> {
    let length = if launch.is_some() {
        AWAITING_RECORD_BYTES
    } else {
        RECORD_BYTES
    };
    let mut bytes = BoundedPlaintext::new(Vec::with_capacity(length).into())
        .map_err(store_error)?
        .into_zeroizing();
    bytes.extend_from_slice(PREFIX);
    bytes.push(if launch.is_some() {
        AWAITING_CALLBACK
    } else {
        PENDING
    });
    bytes.extend_from_slice(&binding);
    bytes.push(0); // Unattempted PreparedForLaunch, or verified AwaitingCallback.
    append_time(&mut bytes, pending.created_at)?;
    append_time(&mut bytes, pending.expires_at)?;
    bytes.extend_from_slice(&pending.url_digest);
    bytes.extend_from_slice(&pending.target_digest);
    for secret in [&pending.state, &pending.nonce, &pending.verifier] {
        if !canonical_challenge(secret.as_str().as_bytes()) {
            return Err(OidcPendingFlowError::InvalidRecord);
        }
        bytes.extend_from_slice(secret.as_str().as_bytes());
    }
    append_browser_binding(&mut bytes, browser)?;
    if let Some(launch) = launch {
        append_launch(&mut bytes, launch);
    }
    BoundedPlaintext::new(bytes).map_err(store_error)
}

fn attempted_record(binding: [u8; 32]) -> Result<BoundedPlaintext, OidcPendingFlowError> {
    let mut bytes = BoundedPlaintext::new(Vec::with_capacity(PREFIX.len() + 1 + 32 + 1).into())
        .map_err(store_error)?
        .into_zeroizing();
    bytes.extend_from_slice(PREFIX);
    bytes.push(PENDING);
    bytes.extend_from_slice(&binding);
    bytes.push(1);
    BoundedPlaintext::new(bytes).map_err(store_error)
}

fn consumed_record(binding: [u8; 32]) -> Result<BoundedPlaintext, OidcPendingFlowError> {
    let mut bytes = BoundedPlaintext::new(Vec::with_capacity(PREFIX.len() + 1 + 32).into())
        .map_err(store_error)?
        .into_zeroizing();
    bytes.extend_from_slice(PREFIX);
    bytes.push(CONSUMED);
    bytes.extend_from_slice(&binding);
    BoundedPlaintext::new(bytes).map_err(store_error)
}

fn encode_code_ready(
    grant: &OidcCodeGrant,
    flow_created_at: SystemTime,
    binding: [u8; 32],
    browser: &OidcBrowserFlowBinding,
    launch: &OidcVerifiedBrowserLaunch,
    callback_receipt: [u8; 32],
) -> Result<BoundedPlaintext, OidcPendingFlowError> {
    if !vschar(grant.code.as_str(), MAX_FIELD_BYTES)
        || !canonical_challenge(grant.nonce.as_str().as_bytes())
        || !canonical_challenge(grant.verifier.as_str().as_bytes())
        || grant.created_at < flow_created_at
        || callback_receipt_digest(binding, launch, grant)? != callback_receipt
    {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let lifetime = grant
        .expires_at
        .duration_since(flow_created_at)
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    if lifetime.is_zero() || lifetime > MAX_FLOW_LIFETIME || grant.created_at >= grant.expires_at {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let length = CODE_RECORD_FIXED_BYTES + grant.code.as_str().len();
    let mut bytes = BoundedPlaintext::new(Vec::with_capacity(length).into())
        .map_err(store_error)?
        .into_zeroizing();
    bytes.extend_from_slice(PREFIX);
    bytes.push(CODE_READY);
    bytes.extend_from_slice(&binding);
    for time in [flow_created_at, grant.created_at, grant.expires_at] {
        append_time(&mut bytes, time)?;
    }
    bytes.extend_from_slice(&grant.launch_url_digest);
    bytes.extend_from_slice(&grant.callback_digest);
    bytes.extend_from_slice(grant.nonce.as_str().as_bytes());
    bytes.extend_from_slice(grant.verifier.as_str().as_bytes());
    append_browser_binding(&mut bytes, browser)?;
    append_launch(&mut bytes, launch);
    bytes.extend_from_slice(&callback_receipt);
    let code_length = u32::try_from(grant.code.as_str().len())
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    bytes.extend_from_slice(&code_length.to_be_bytes());
    bytes.extend_from_slice(grant.code.as_str().as_bytes());
    BoundedPlaintext::new(bytes).map_err(store_error)
}

#[allow(clippy::type_complexity)]
fn decode_code_ready(
    record: &BoundedPlaintext,
    binding: [u8; 32],
    configuration: &OidcCodeFlowConfiguration,
) -> Result<
    (
        OidcCodeGrant,
        SystemTime,
        OidcBrowserFlowBinding,
        OidcVerifiedBrowserLaunch,
        [u8; 32],
    ),
    OidcPendingFlowError,
> {
    let bytes = record.as_bytes();
    if !(CODE_RECORD_FIXED_BYTES + 1..=MAX_CODE_RECORD_BYTES).contains(&bytes.len())
        || record.allocated_bytes() > MAX_CODE_RECORD_ALLOCATION
        || !bytes.starts_with(PREFIX)
        || bytes[PREFIX.len()] != CODE_READY
    {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let mut offset = PREFIX.len() + 1;
    if read_array::<32>(bytes, &mut offset)? != binding {
        return Err(OidcPendingFlowError::BindingMismatch);
    }
    let flow_created_at = read_time(bytes, &mut offset)?;
    let created_at = read_time(bytes, &mut offset)?;
    let expires_at = read_time(bytes, &mut offset)?;
    let lifetime = expires_at
        .duration_since(flow_created_at)
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    if lifetime.is_zero()
        || lifetime > MAX_FLOW_LIFETIME
        || created_at < flow_created_at
        || created_at >= expires_at
    {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let launch_url_digest = read_array::<32>(bytes, &mut offset)?;
    let callback_digest = read_array::<32>(bytes, &mut offset)?;
    let nonce = read_challenge(bytes, &mut offset)?;
    let verifier = read_challenge(bytes, &mut offset)?;
    let browser = read_browser_binding(bytes, &mut offset)?;
    let launch = read_launch(bytes, &mut offset)?;
    let callback_receipt = read_array::<32>(bytes, &mut offset)?;
    let code_length = u32::from_be_bytes(read_array::<4>(bytes, &mut offset)?);
    let code_bytes = bytes
        .get(offset..)
        .ok_or(OidcPendingFlowError::InvalidRecord)?;
    if usize::try_from(code_length).ok() != Some(code_bytes.len()) {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let code = std::str::from_utf8(code_bytes).map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    if !vschar(code, MAX_FIELD_BYTES) {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let grant = OidcCodeGrant {
        configuration: configuration.clone(),
        code: SecretString::from_string(code.to_owned()),
        verifier,
        nonce,
        launch_url_digest,
        callback_digest,
        created_at,
        expires_at,
        persistent_custody: None,
        pending_redemption: None,
    };
    if callback_receipt_digest(binding, &launch, &grant)? != callback_receipt {
        return Err(OidcPendingFlowError::BindingMismatch);
    }
    Ok((grant, flow_created_at, browser, launch, callback_receipt))
}

fn decode_pending(
    record: &BoundedPlaintext,
    binding: [u8; 32],
    configuration: &OidcCodeFlowConfiguration,
) -> Result<
    (
        PreparedOidcAuthorization,
        OidcBrowserFlowBinding,
        Option<OidcVerifiedBrowserLaunch>,
    ),
    OidcPendingFlowError,
> {
    let bytes = record.as_bytes();
    if record.allocated_bytes() > MAX_RECORD_ALLOCATION
        || !bytes.starts_with(PREFIX)
        || bytes.len() < PREFIX.len() + 1 + 32 + 1
    {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let kind = bytes[PREFIX.len()];
    let mut offset = PREFIX.len() + 1;
    if read_array::<32>(bytes, &mut offset)? != binding {
        return Err(OidcPendingFlowError::BindingMismatch);
    }
    let attempted = read_array::<1>(bytes, &mut offset)?[0];
    if kind == PENDING && attempted == 1 {
        return Err(OidcPendingFlowError::ConsumedOrChanged);
    }
    if attempted != 0
        || !((kind == PENDING && bytes.len() == RECORD_BYTES)
            || (kind == AWAITING_CALLBACK && bytes.len() == AWAITING_RECORD_BYTES))
    {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let created_at = read_time(bytes, &mut offset)?;
    let expires_at = read_time(bytes, &mut offset)?;
    let lifetime = expires_at
        .duration_since(created_at)
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    if lifetime.is_zero() || lifetime > MAX_FLOW_LIFETIME {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let url_digest = read_array::<32>(bytes, &mut offset)?;
    let target_digest = read_array::<32>(bytes, &mut offset)?;
    let state = read_challenge(bytes, &mut offset)?;
    let nonce = read_challenge(bytes, &mut offset)?;
    let verifier = read_challenge(bytes, &mut offset)?;
    let browser = read_browser_binding(bytes, &mut offset)?;
    let launch = if kind == AWAITING_CALLBACK {
        Some(read_launch(bytes, &mut offset)?)
    } else {
        None
    };
    if offset != bytes.len() {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let pending =
        configuration.prepare_from_challenges(state, nonce, verifier, created_at, expires_at)?;
    if pending.url_digest != url_digest || pending.target_digest != target_digest {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    Ok((pending, browser, launch))
}

fn append_browser_binding(
    bytes: &mut Vec<u8>,
    binding: &OidcBrowserFlowBinding,
) -> Result<(), OidcPendingFlowError> {
    validate_session(binding.session.as_str())?;
    if binding.key_generation == 0 {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    bytes.extend_from_slice(&binding.key_generation.to_be_bytes());
    bytes.extend_from_slice(&binding.key_digest);
    append_time(bytes, binding.retain_until)?;
    let length = u16::try_from(binding.session.as_str().len())
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(binding.session.as_str().as_bytes());
    bytes.resize(
        bytes.len() + MAX_BROWSER_SESSION_BYTES - usize::from(length),
        0,
    );
    Ok(())
}

fn read_browser_binding(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<OidcBrowserFlowBinding, OidcPendingFlowError> {
    let key_generation = u64::from_be_bytes(read_array::<8>(bytes, offset)?);
    let key_digest = read_array::<32>(bytes, offset)?;
    let retain_until = read_time(bytes, offset)?;
    let length = usize::from(u16::from_be_bytes(read_array::<2>(bytes, offset)?));
    let session = read_array::<MAX_BROWSER_SESSION_BYTES>(bytes, offset)?;
    if key_generation == 0
        || length == 0
        || length > MAX_BROWSER_SESSION_BYTES
        || session[length..].iter().any(|byte| *byte != 0)
    {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let session =
        std::str::from_utf8(&session[..length]).map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    validate_session(session)?;
    Ok(OidcBrowserFlowBinding {
        key_generation,
        key_digest,
        retain_until,
        session: SecretString::from_string(session.to_owned()),
    })
}

fn append_launch(bytes: &mut Vec<u8>, launch: &OidcVerifiedBrowserLaunch) {
    bytes.extend_from_slice(&launch.capability.encode());
    bytes.extend_from_slice(&launch.deadline.as_nanos().to_be_bytes());
    bytes.extend_from_slice(&launch.target_digest);
    bytes.extend_from_slice(&launch.request_digest);
    bytes.extend_from_slice(&launch.receipt_digest);
}

fn read_launch(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<OidcVerifiedBrowserLaunch, OidcPendingFlowError> {
    let capability = PersistentBlobRevision::decode(&read_array::<REVISION_BYTES>(bytes, offset)?)
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    let deadline = Time::from_nanos(u64::from_be_bytes(read_array::<8>(bytes, offset)?));
    let target_digest = read_array::<32>(bytes, offset)?;
    let request_digest = read_array::<32>(bytes, offset)?;
    let receipt_digest = read_array::<32>(bytes, offset)?;
    if deadline == Time::MAX || deadline.as_nanos() == 0 || capability.generation() < 2 {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    Ok(OidcVerifiedBrowserLaunch {
        capability,
        deadline,
        target_digest,
        request_digest,
        receipt_digest,
    })
}

fn read_time(bytes: &[u8], offset: &mut usize) -> Result<SystemTime, OidcPendingFlowError> {
    let seconds = u64::from_be_bytes(read_array::<8>(bytes, offset)?);
    let nanos = u32::from_be_bytes(read_array::<4>(bytes, offset)?);
    if nanos >= 1_000_000_000 {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::new(seconds, nanos))
        .ok_or(OidcPendingFlowError::InvalidRecord)
}

fn read_array<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], OidcPendingFlowError> {
    let end = offset
        .checked_add(N)
        .ok_or(OidcPendingFlowError::InvalidRecord)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(OidcPendingFlowError::InvalidRecord)?
        .try_into()
        .map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    *offset = end;
    Ok(value)
}

fn canonical_challenge(bytes: &[u8]) -> bool {
    bytes.len() == CHALLENGE_BYTES
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_'))
        && b"AEIMQUYcgkosw048".contains(&bytes[CHALLENGE_BYTES - 1])
}

fn read_challenge(bytes: &[u8], offset: &mut usize) -> Result<SecretString, OidcPendingFlowError> {
    let end = offset
        .checked_add(CHALLENGE_BYTES)
        .ok_or(OidcPendingFlowError::InvalidRecord)?;
    let field = bytes
        .get(*offset..end)
        .ok_or(OidcPendingFlowError::InvalidRecord)?;
    if !canonical_challenge(field) {
        return Err(OidcPendingFlowError::InvalidRecord);
    }
    let text = std::str::from_utf8(field).map_err(|_| OidcPendingFlowError::InvalidRecord)?;
    *offset = end;
    Ok(SecretString::from_string(text.to_owned()))
}
