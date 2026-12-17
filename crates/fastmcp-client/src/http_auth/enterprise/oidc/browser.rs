//! Signed browser-adapter receipts for the protected enterprise OIDC flow.
//!
//! An embedding supplies the browser UX and separately imports the adapter's
//! purpose-specific public keys. A verified receipt proves what that admitted
//! adapter asserted; it does not prove an honest browser emitted the bytes.
//! Captured-wire qualification and the external storage deployment remain the
//! embedding's responsibility. No browser, signer or network runtime is built
//! here, and neither backend outcomes nor caller booleans authorize callbacks.

#[cfg(test)]
pub(in crate::http_auth::enterprise) mod tests;

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use asupersync::Cx;
use asupersync::security::SecretString;
use asupersync::types::Time;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fastmcp_core::persistent::PersistentBlobRevision;
use fastmcp_protocol::jose::{AdmittedRsaJwks, MAX_JWKS_BYTES, verify_compact_jws_rs256};
use fastmcp_protocol::security_admission::{SecurityDocumentKind, admit_security_document};
use serde_json::Value;

use super::{MAX_FLOW_LIFETIME, PreparedOidcAuthorization, digest};

const MAX_VERIFIER_ID_BYTES: usize = 128;
pub(super) const MAX_BROWSER_SESSION_BYTES: usize = 256;
const MAX_RECEIPT_BYTES: usize = 4096;
const MAX_RECEIPT_HEADER_BYTES: usize = 1024;
const MAX_LAUNCH_BINDING_BYTES: usize = 8192;
const RECEIPT_TYPE: &str = "fastmcp-oidc-browser-launch+jwt";

/// Fixed diagnostics contain no session, callback, launch URL or adapter text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OidcBrowserError {
    InvalidConfiguration,
    InvalidSession,
    InvalidLifetime,
    KeyUnavailable,
    InvalidReceipt,
    BindingMismatch,
}

impl fmt::Display for OidcBrowserError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "invalid OIDC browser-adapter configuration",
            Self::InvalidSession => "invalid OIDC browser-session reference",
            Self::InvalidLifetime => "invalid OIDC browser-launch lifetime",
            Self::KeyUnavailable => "the pinned OIDC browser receipt key is unavailable",
            Self::InvalidReceipt => "the OIDC browser-launch receipt was refused",
            Self::BindingMismatch => "the OIDC browser-launch receipt binding differs",
        })
    }
}

impl std::error::Error for OidcBrowserError {}

/// One explicitly imported public key for browser-adapter receipts only.
///
/// A generation contains exactly one RSA key. The embedding must retain its
/// verification authority through retain_until, including process restarts.
/// This import is independent of OIDC ID-token and ID-JAG signing authority.
pub struct OidcBrowserReceiptKey {
    generation: u64,
    keys: AdmittedRsaJwks,
    document_digest: [u8; 32],
    retain_until: SystemTime,
}

impl OidcBrowserReceiptKey {
    pub fn from_trusted_jwks(
        generation: u64,
        jwks: &[u8],
        retain_until: SystemTime,
    ) -> Result<Self, OidcBrowserError> {
        if generation == 0 || retain_until <= SystemTime::UNIX_EPOCH {
            return Err(OidcBrowserError::InvalidConfiguration);
        }
        let keys =
            AdmittedRsaJwks::from_json(jwks).map_err(|_| OidcBrowserError::InvalidConfiguration)?;
        if keys.len() != 1 {
            return Err(OidcBrowserError::InvalidConfiguration);
        }
        let document_digest =
            digest(jwks, MAX_JWKS_BYTES).map_err(|_| OidcBrowserError::InvalidConfiguration)?;
        Ok(Self {
            generation,
            keys,
            document_digest,
            retain_until,
        })
    }
}

/// A named, independently configured active/previous receipt-key authority.
///
/// New flows select active. Resume resolves the exact originally pinned key
/// generation and document digest against active or previous; it never selects
/// a replacement key or renews the original flow lifetime.
pub struct OidcBrowserLaunchReceiptVerifier {
    id: String,
    provider_generation: u64,
    active: OidcBrowserReceiptKey,
    previous: Option<OidcBrowserReceiptKey>,
}

impl OidcBrowserLaunchReceiptVerifier {
    pub fn new(
        id: &str,
        provider_generation: u64,
        active: OidcBrowserReceiptKey,
        previous: Option<OidcBrowserReceiptKey>,
    ) -> Result<Self, OidcBrowserError> {
        if id.is_empty()
            || id.len() > MAX_VERIFIER_ID_BYTES
            || !id.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
            || provider_generation == 0
            || previous
                .as_ref()
                .is_some_and(|key| key.generation >= active.generation)
        {
            return Err(OidcBrowserError::InvalidConfiguration);
        }
        Ok(Self {
            id: id.to_owned(),
            provider_generation,
            active,
            previous,
        })
    }

    fn key(
        &self,
        binding: &OidcBrowserFlowBinding,
    ) -> Result<&OidcBrowserReceiptKey, OidcBrowserError> {
        let key = if self.active.generation == binding.key_generation {
            &self.active
        } else {
            self.previous
                .as_ref()
                .filter(|key| key.generation == binding.key_generation)
                .ok_or(OidcBrowserError::KeyUnavailable)?
        };
        if key.document_digest != binding.key_digest || key.retain_until < binding.retain_until {
            return Err(OidcBrowserError::KeyUnavailable);
        }
        Ok(key)
    }
}

/// Immutable adapter artifact/configuration and independent receipt authority.
///
/// Reconstruct the flow-store owner with current trusted configuration after a
/// restart or configuration replacement. Changing a stable adapter/provider
/// dimension invalidates restored flows. Existing live owners retain their
/// admitted immutable authority until expiry; this type is not a dynamic key
/// revocation observer.
pub struct OidcBrowserConfiguration {
    artifact_digest: [u8; 32],
    configuration_digest: [u8; 32],
    adapter_generation: u64,
    verifier: Arc<OidcBrowserLaunchReceiptVerifier>,
    stable_binding: [u8; 32],
}

impl OidcBrowserConfiguration {
    pub fn new(
        artifact_digest: [u8; 32],
        configuration_digest: [u8; 32],
        adapter_generation: u64,
        verifier: Arc<OidcBrowserLaunchReceiptVerifier>,
    ) -> Result<Self, OidcBrowserError> {
        if artifact_digest == [0; 32] || configuration_digest == [0; 32] || adapter_generation == 0
        {
            return Err(OidcBrowserError::InvalidConfiguration);
        }
        let mut bytes = b"fastmcp-oidc-browser-authority-v1".to_vec();
        bytes.extend_from_slice(&artifact_digest);
        bytes.extend_from_slice(&configuration_digest);
        bytes.extend_from_slice(&adapter_generation.to_be_bytes());
        append_text(&mut bytes, &verifier.id)?;
        bytes.extend_from_slice(&verifier.provider_generation.to_be_bytes());
        let stable_binding = binding_digest(&bytes)?;
        Ok(Self {
            artifact_digest,
            configuration_digest,
            adapter_generation,
            verifier,
            stable_binding,
        })
    }

    pub(super) fn stable_binding(&self) -> &[u8; 32] {
        &self.stable_binding
    }

    pub(super) fn prepare_binding(
        &self,
        session: &str,
        created_at: SystemTime,
        expires_at: SystemTime,
    ) -> Result<OidcBrowserFlowBinding, OidcBrowserError> {
        validate_session(session)?;
        let binding = OidcBrowserFlowBinding {
            key_generation: self.verifier.active.generation,
            key_digest: self.verifier.active.document_digest,
            retain_until: self.verifier.active.retain_until,
            session: SecretString::from_string(session.to_owned()),
        };
        self.admit_binding(&binding, created_at, expires_at)?;
        Ok(binding)
    }

    pub(super) fn admit_binding(
        &self,
        binding: &OidcBrowserFlowBinding,
        created_at: SystemTime,
        expires_at: SystemTime,
    ) -> Result<(), OidcBrowserError> {
        validate_session(binding.session.as_str())?;
        let lifetime = expires_at
            .duration_since(created_at)
            .map_err(|_| OidcBrowserError::InvalidLifetime)?;
        let minimum_retention = created_at
            .checked_add(MAX_FLOW_LIFETIME)
            .ok_or(OidcBrowserError::InvalidLifetime)?;
        if lifetime.is_zero()
            || lifetime > MAX_FLOW_LIFETIME
            || binding.retain_until < minimum_retention
        {
            return Err(OidcBrowserError::InvalidLifetime);
        }
        self.verifier.key(binding)?;
        Ok(())
    }

    pub(super) fn request_digest(
        &self,
        flow: &OidcBrowserFlowBinding,
        authorization_endpoint: &str,
        facts: &OidcBrowserRequestBinding,
    ) -> Result<[u8; 32], OidcBrowserError> {
        self.admit_binding(flow, facts.created_at, facts.expires_at)?;
        if facts.deadline == Time::MAX || facts.deadline.as_nanos() == 0 {
            return Err(OidcBrowserError::InvalidLifetime);
        }
        let mut bytes = b"fastmcp-sealed-oidc-browser-launch-v1".to_vec();
        append_text(&mut bytes, "GET")?;
        append_text(&mut bytes, authorization_endpoint)?;
        bytes.extend_from_slice(&facts.url_digest);
        bytes.extend_from_slice(&facts.target_digest);
        bytes.extend_from_slice(&facts.capability.encode());
        bytes.extend_from_slice(&facts.policy_binding);
        bytes.extend_from_slice(self.stable_binding());
        bytes.extend_from_slice(&flow.key_generation.to_be_bytes());
        bytes.extend_from_slice(&flow.key_digest);
        append_time(&mut bytes, flow.retain_until)?;
        append_text(&mut bytes, flow.session.as_str())?;
        append_time(&mut bytes, facts.created_at)?;
        append_time(&mut bytes, facts.expires_at)?;
        bytes.extend_from_slice(&facts.deadline.as_nanos().to_be_bytes());
        binding_digest(&bytes)
    }

    pub(super) fn verify(
        &self,
        receipt: OidcBrowserLaunchReceipt,
        binding: &OidcBrowserFlowBinding,
        expected_request: [u8; 32],
    ) -> Result<[u8; 32], OidcBrowserError> {
        let key = self.verifier.key(binding)?;
        let compact = receipt.compact.as_str();
        let header_segment = compact
            .split('.')
            .next()
            .ok_or(OidcBrowserError::InvalidReceipt)?;
        // Bound the decoded header allocation before invoking the base64 codec.
        if header_segment.is_empty()
            || header_segment.len() > MAX_RECEIPT_HEADER_BYTES.div_ceil(3) * 4
        {
            return Err(OidcBrowserError::InvalidReceipt);
        }
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_segment)
            .map_err(|_| OidcBrowserError::InvalidReceipt)?;
        if header_bytes.len() > MAX_RECEIPT_HEADER_BYTES
            || URL_SAFE_NO_PAD.encode(&header_bytes) != header_segment
        {
            return Err(OidcBrowserError::InvalidReceipt);
        }
        admit_security_document(
            SecurityDocumentKind::CompactJwsProtectedHeader,
            &header_bytes,
        )
        .map_err(|_| OidcBrowserError::InvalidReceipt)?;
        let header: Value =
            serde_json::from_slice(&header_bytes).map_err(|_| OidcBrowserError::InvalidReceipt)?;
        let header = header.as_object().ok_or(OidcBrowserError::InvalidReceipt)?;
        if header.len() != 3
            || header.get("alg").and_then(Value::as_str) != Some("RS256")
            || header.get("typ").and_then(Value::as_str) != Some(RECEIPT_TYPE)
            || header
                .get("kid")
                .and_then(Value::as_str)
                .is_none_or(|kid| !key.keys.contains_kid(kid))
        {
            return Err(OidcBrowserError::InvalidReceipt);
        }
        let verified = verify_compact_jws_rs256(compact, &key.keys)
            .map_err(|_| OidcBrowserError::InvalidReceipt)?;
        let claims = verified
            .claims()
            .as_object()
            .ok_or(OidcBrowserError::InvalidReceipt)?;
        if claims.len() != 3
            || claims.get("version").and_then(Value::as_u64) != Some(1)
            || claims.get("dispatch").and_then(Value::as_str) != Some("launched")
        {
            return Err(OidcBrowserError::InvalidReceipt);
        }
        if claims.get("request_sha256").and_then(Value::as_str)
            != Some(hex_digest(&expected_request).as_str())
        {
            return Err(OidcBrowserError::BindingMismatch);
        }
        digest(compact.as_bytes(), MAX_RECEIPT_BYTES).map_err(|_| OidcBrowserError::InvalidReceipt)
    }
}

/// An unverified, bounded adapter signature. Construction grants no authority.
/// Only the protected flow's verifier can attach it to callback admission.
pub struct OidcBrowserLaunchReceipt {
    compact: SecretString,
}

impl OidcBrowserLaunchReceipt {
    pub fn from_compact_jws(compact: &str) -> Result<Self, OidcBrowserError> {
        if compact.is_empty()
            || compact.len() > MAX_RECEIPT_BYTES
            || !compact.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        {
            return Err(OidcBrowserError::InvalidReceipt);
        }
        Ok(Self {
            compact: SecretString::from_string(compact.to_owned()),
        })
    }
}

/// The adapter cannot return a token, credential, callback verdict or retry.
pub enum OidcBrowserLaunchOutcome {
    Launched(OidcBrowserLaunchReceipt),
    NotLaunched,
    Unknown,
}

/// External browser UX only. The immutable request must be transported exactly.
/// A receipt is signed only after the adapter's own admitted launch succeeded.
/// Polling and dropping this future remain in the initiating caller's context.
pub trait EnterpriseIdentityAssertionBackend: Send + Sync + 'static {
    fn start<'a>(
        &'a self,
        cx: &'a Cx,
        launch: OidcBrowserAuthorizationLaunch<'a>,
    ) -> Pin<Box<dyn Future<Output = OidcBrowserLaunchOutcome> + Send + 'a>>;
}

/// A sealed request created only after winning persistent launch ownership.
/// It deliberately has no public constructor, Clone, Debug or serialization.
///
/// Sign exactly the closed receipt claims {version:1, dispatch:"launched",
/// request_sha256:<lowercase hex request_digest>} with an RS256 compact JWS
/// whose only protected members are alg, kid and
/// typ="fastmcp-oidc-browser-launch+jwt". The request digest uses a versioned,
/// length-framed encoding of every exact launch, flow and authority dimension.
pub struct OidcBrowserAuthorizationLaunch<'a> {
    pending: &'a PreparedOidcAuthorization,
    configuration: &'a OidcBrowserConfiguration,
    flow: &'a OidcBrowserFlowBinding,
    capability: PersistentBlobRevision,
    policy_binding: [u8; 32],
    deadline: Time,
    request_digest: [u8; 32],
}

impl<'a> OidcBrowserAuthorizationLaunch<'a> {
    pub(super) fn new(
        pending: &'a PreparedOidcAuthorization,
        configuration: &'a OidcBrowserConfiguration,
        flow: &'a OidcBrowserFlowBinding,
        capability: PersistentBlobRevision,
        policy_binding: [u8; 32],
        deadline: Time,
    ) -> Result<Self, OidcBrowserError> {
        let facts = OidcBrowserRequestBinding {
            capability,
            policy_binding,
            deadline,
            url_digest: pending.url_digest,
            target_digest: pending.target_digest,
            created_at: pending.created_at,
            expires_at: pending.expires_at,
        };
        let request_digest = configuration.request_digest(
            flow,
            pending.configuration.authorization_endpoint.as_str(),
            &facts,
        )?;
        Ok(Self {
            pending,
            configuration,
            flow,
            capability,
            policy_binding,
            deadline,
            request_digest,
        })
    }

    pub const fn method(&self) -> &'static str {
        "GET"
    }
    pub fn authorization_endpoint(&self) -> &str {
        self.pending.configuration.authorization_endpoint.as_str()
    }
    /// Contains state and nonce. The adapter must not log these sealed bytes.
    pub fn authorization_url(&self) -> &str {
        self.pending.authorization_url()
    }
    pub fn request_target(&self) -> &str {
        self.pending.request_target()
    }
    pub fn authorization_url_digest(&self) -> &[u8; 32] {
        &self.pending.url_digest
    }
    pub fn request_target_digest(&self) -> &[u8; 32] {
        &self.pending.target_digest
    }
    pub const fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }
    pub const fn capability(&self) -> PersistentBlobRevision {
        self.capability
    }
    pub fn browser_session_reference(&self) -> &str {
        self.flow.session.as_str()
    }
    pub const fn deadline(&self) -> Time {
        self.deadline
    }
    pub fn expires_at(&self) -> SystemTime {
        self.pending.expires_at
    }
    pub fn issuer(&self) -> &str {
        self.pending.configuration.profile.idp_issuer()
    }
    pub fn client_id(&self) -> &str {
        self.pending.configuration.profile.idp_client_id()
    }
    pub fn redirect_uri(&self) -> &str {
        &self.pending.configuration.redirect_uri
    }
    pub const fn policy_binding_digest(&self) -> &[u8; 32] {
        &self.policy_binding
    }
    pub fn adapter_artifact_digest(&self) -> &[u8; 32] {
        &self.configuration.artifact_digest
    }
    pub fn adapter_configuration_digest(&self) -> &[u8; 32] {
        &self.configuration.configuration_digest
    }
    pub fn adapter_generation(&self) -> u64 {
        self.configuration.adapter_generation
    }
    pub fn receipt_verifier_id(&self) -> &str {
        &self.configuration.verifier.id
    }
    pub fn receipt_provider_generation(&self) -> u64 {
        self.configuration.verifier.provider_generation
    }
    pub fn receipt_key_generation(&self) -> u64 {
        self.flow.key_generation
    }
    pub fn receipt_key_digest(&self) -> &[u8; 32] {
        &self.flow.key_digest
    }
}

pub(super) struct OidcBrowserFlowBinding {
    pub(super) key_generation: u64,
    pub(super) key_digest: [u8; 32],
    pub(super) retain_until: SystemTime,
    pub(super) session: SecretString,
}

pub(super) struct OidcBrowserRequestBinding {
    pub(super) capability: PersistentBlobRevision,
    pub(super) policy_binding: [u8; 32],
    pub(super) deadline: Time,
    pub(super) url_digest: [u8; 32],
    pub(super) target_digest: [u8; 32],
    pub(super) created_at: SystemTime,
    pub(super) expires_at: SystemTime,
}

#[derive(Clone, Copy)]
pub(super) struct OidcVerifiedBrowserLaunch {
    pub(super) capability: PersistentBlobRevision,
    pub(super) deadline: Time,
    pub(super) target_digest: [u8; 32],
    pub(super) request_digest: [u8; 32],
    pub(super) receipt_digest: [u8; 32],
}

pub(super) fn validate_session(session: &str) -> Result<(), OidcBrowserError> {
    if session.is_empty()
        || session.len() > MAX_BROWSER_SESSION_BYTES
        || !session.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        Err(OidcBrowserError::InvalidSession)
    } else {
        Ok(())
    }
}

fn append_text(bytes: &mut Vec<u8>, text: &str) -> Result<(), OidcBrowserError> {
    if bytes.len().saturating_add(8).saturating_add(text.len()) > MAX_LAUNCH_BINDING_BYTES {
        return Err(OidcBrowserError::InvalidConfiguration);
    }
    bytes.extend_from_slice(&(text.len() as u64).to_be_bytes());
    bytes.extend_from_slice(text.as_bytes());
    Ok(())
}

fn append_time(bytes: &mut Vec<u8>, time: SystemTime) -> Result<(), OidcBrowserError> {
    let duration: Duration = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| OidcBrowserError::InvalidLifetime)?;
    bytes.extend_from_slice(&duration.as_secs().to_be_bytes());
    bytes.extend_from_slice(&duration.subsec_nanos().to_be_bytes());
    Ok(())
}

fn binding_digest(bytes: &[u8]) -> Result<[u8; 32], OidcBrowserError> {
    digest(bytes, MAX_LAUNCH_BINDING_BYTES).map_err(|_| OidcBrowserError::InvalidConfiguration)
}

fn hex_digest(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    text
}
