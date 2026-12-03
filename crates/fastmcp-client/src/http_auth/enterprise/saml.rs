//! Enterprise SAML 2.0 assertion admission, metadata pinning, replay guard,
//! branch separation, and RFC 8693 SAML-to-ID-JAG token exchange (`AUTHX-04`).
//!
//! This module implements the SAML 2.0 enterprise authentication branch beside
//! the OIDC branch (`enterprise::oidc`) while enforcing strict isolation:
//! - SAML verification keys (`SamlVerificationKeys`) are imported separately
//!   from `OidcVerificationKeys` and `IdJagVerificationKeys`.
//! - IdP `<md:EntityDescriptor>` metadata is zero-XXE parsed and pinned to an
//!   exact operator-supplied SHA-256 digest (detecting any metadata drift).
//! - Verified SAML assertions are one-use fenced via `SamlAssertionReplayGuard`
//!   keyed on `(issuer, assertion_id)` and canonical `assertion_digest` through
//!   `not_on_or_after + clock_skew`, refusing replays fail-closed.
//! - `NormalizedEnterpriseIdentity` tags every principal with its explicit
//!   `EnterpriseAuthBranch` (`Oidc` vs `Saml`), preventing cross-branch
//!   principal substitution even when issuer, subject, and tenant strings match.
//! - `EnterpriseBranchReadiness` keeps OIDC and SAML readiness strictly
//!   independent so one branch can never mask the other.
//! - `build_saml_to_id_jag_exchange_request` and
//!   `EnterpriseExchangeDriver::exchange_saml_grant_for_id_jag` /
//!   `exchange_saml_grant_for_id_jag_with_provider` consume a one-shot
//!   `VerifiedSamlAssertionGrant`, post the RFC 8693 token-exchange request
//!   (`subject_token_type=urn:ietf:params:oauth:token-type:saml2`,
//!   `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`) over the
//!   guarded HTTPS transport, and feed into the exact same signed ID-JAG
//!   admission boundary (`EnterpriseIdJagResponse`).
//!
//! No-claim boundary: this module provides bounded local SAML verification,
//! metadata-drift pinning, in-process replay fencing, and guarded HTTPS RFC
//! 8693 Stage-1 SAML-to-ID-JAG exchange. Browser SSO launch, ACS HTTP
//! reception, durable multi-node replay storage, and live external IdP interop
//! remain deployment responsibilities outside this unit.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asupersync::security::SecretString;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fastmcp_core::{Sha256Digest, crypto::sha256_bounded};
use fastmcp_protocol::jose::enterprise::{
    IdJagVerificationKeys, JwtTimePolicy, ResourceTenantExpectation, TenantExpectation,
    VerifiedOidcIdToken,
};
pub use fastmcp_protocol::jose::saml::{
    ALG_ENVELOPED_SIGNATURE, ALG_RSA_SHA256, ALG_SHA256, AdmittedSamlIdpMetadata,
    MAX_SAML_ASSERTION_BYTES, MAX_SAML_ASSERTION_ID_BYTES, MAX_SAML_METADATA_BYTES,
    MAX_SAML_SUBJECT_BYTES, NS_EXC_C14N, NS_SAML2_ASSERTION, NS_SAML2_METADATA, NS_SAML2_PROTOCOL,
    NS_XMLDSIG, SAML2_CM_BEARER, SAML2_STATUS_SUCCESS, SamlAssertionExpectations, SamlRsaKeySpec,
    SamlSubjectId, SamlTenantId, SamlVerificationError, SamlVerificationKeys,
    VerifiedSamlAssertion, admit_saml_idp_metadata, validate_saml_entity_id,
    validate_saml_expectations, verify_saml_assertion, verify_standalone_saml_assertion,
};
use fastmcp_transport::GuardedHttpRequest;

use super::policy::{
    EnterpriseProfile, ID_JAG_TOKEN_TYPE, RequestedEnterpriseScopeSet, TOKEN_EXCHANGE_GRANT,
};
use super::response::{
    EnterpriseClientSecret, EnterpriseExchangeError, EnterpriseIdJagResponse,
    EnterpriseResponseError, EnterpriseResponseOutcome, EnterpriseResponsePolicy,
    EnterpriseTokenResponse, build_confidential_token_request_with_limit,
};

/// RFC 8693 §3 token type identifier for SAML 2.0 assertions.
pub const SAML2_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:saml2";
/// RFC 7522 OAuth 2.0 SAML 2.0 bearer assertion grant type identifier.
pub const SAML2_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:saml2-bearer";
/// Maximum entries retained by one in-process `SamlAssertionReplayGuard`.
pub const MAX_SAML_REPLAY_ENTRIES: usize = 16_384;
/// Maximum `application/x-www-form-urlencoded` body size for RFC 8693 SAML
/// token exchange (fits a full `MAX_SAML_ASSERTION_BYTES` base64url payload
/// plus bounded client credentials and exchange parameters).
pub const MAX_SAML_EXCHANGE_FORM_BYTES: usize = 96 * 1_024;

/// Redacted SAML admission and exchange diagnostics. Never exposes XML,
/// assertions, keys, secrets, subjects, or peer bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SamlExchangeError {
    /// Operator configuration or policy inputs are invalid.
    InvalidConfiguration,
    /// SAML XML or signature verification failed.
    Verification(SamlVerificationError),
    /// Supplied IdP metadata bytes did not match the operator-pinned SHA-256 digest.
    MetadataDrift,
    /// Metadata signing certificates did not match any pinned certificate digest in the keys.
    MetadataKeyPinMismatch,
    /// Assertion ID or canonical digest was already consumed within its retention window.
    ReplayDetected,
    /// Replay cache reached its hard entry bound with no expired entries to evict.
    ReplayCapacityExhausted,
    /// Assertion or policy does not match the bound `EnterpriseProfile`.
    ProfileMismatch,
    /// Assertion has expired before exchange request construction.
    AssertionExpired,
    /// Requested scopes exceed the profile's admitted scope set.
    ScopeExpansion,
    /// Confidential RFC 8693 request encoding failed.
    ExchangeEncoding(EnterpriseExchangeError),
    /// Signed ID-JAG response admission failed.
    ResponseRejected(EnterpriseResponseError),
}

impl fmt::Display for SamlExchangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid enterprise SAML policy configuration")
            }
            Self::Verification(err) => err.fmt(formatter),
            Self::MetadataDrift => {
                formatter.write_str("SAML IdP metadata digest drifted from pinned configuration")
            }
            Self::MetadataKeyPinMismatch => {
                formatter.write_str("SAML IdP metadata signing certificate does not match key pin")
            }
            Self::ReplayDetected => {
                formatter.write_str("SAML assertion replay detected; assertion already consumed")
            }
            Self::ReplayCapacityExhausted => {
                formatter.write_str("SAML assertion replay guard capacity exhausted")
            }
            Self::ProfileMismatch => formatter
                .write_str("SAML policy or grant does not match the selected enterprise profile"),
            Self::AssertionExpired => {
                formatter.write_str("SAML assertion expired before RFC 8693 token exchange")
            }
            Self::ScopeExpansion => {
                formatter.write_str("SAML token exchange scope exceeds admitted profile allowance")
            }
            Self::ExchangeEncoding(err) => err.fmt(formatter),
            Self::ResponseRejected(err) => err.fmt(formatter),
        }
    }
}

impl std::error::Error for SamlExchangeError {}

/// Explicit enterprise authentication branch tag.
///
/// OIDC and SAML remain distinct principal namespaces even when sharing an IdP
/// issuer string or raw subject text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EnterpriseAuthBranch {
    /// OpenID Connect authorization-code / ID-token branch.
    Oidc,
    /// SAML 2.0 signed assertion branch.
    Saml,
}

impl EnterpriseAuthBranch {
    /// Canonical lowercase branch label for diagnostics and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Saml => "saml",
        }
    }
}

/// Branch-tagged normalized enterprise identity facts.
///
/// Explicitly prevents OIDC/SAML principal confusion: two identities with
/// identical `issuer`, `subject`, and `tenant` strings are NEVER equal if one
/// came from `EnterpriseAuthBranch::Oidc` and the other from
/// `EnterpriseAuthBranch::Saml`.
#[derive(Clone, Eq, PartialEq)]
pub struct NormalizedEnterpriseIdentity {
    branch: EnterpriseAuthBranch,
    issuer: String,
    subject: String,
    tenant: Option<String>,
    assertion_digest: Sha256Digest,
    key_id: String,
    key_generation: u64,
}

impl NormalizedEnterpriseIdentity {
    /// Constructs a branch-tagged identity from a verified OIDC ID token.
    #[must_use]
    pub fn from_oidc(verified: &VerifiedOidcIdToken) -> Self {
        Self {
            branch: EnterpriseAuthBranch::Oidc,
            issuer: verified.issuer().to_owned(),
            subject: verified.subject().as_str().to_owned(),
            tenant: verified.tenant().map(|t| t.as_str().to_owned()),
            assertion_digest: verified.compact_digest(),
            key_id: verified.key_id().to_owned(),
            key_generation: verified.generation(),
        }
    }

    /// Constructs a branch-tagged identity from a verified SAML 2.0 assertion.
    #[must_use]
    pub fn from_saml(verified: &VerifiedSamlAssertion) -> Self {
        Self {
            branch: EnterpriseAuthBranch::Saml,
            issuer: verified.issuer().to_owned(),
            subject: verified.subject().as_str().to_owned(),
            tenant: verified.tenant().map(|t| t.as_str().to_owned()),
            assertion_digest: verified.assertion_digest(),
            key_id: verified.key_id().to_owned(),
            key_generation: verified.key_generation(),
        }
    }

    #[must_use]
    pub const fn branch(&self) -> EnterpriseAuthBranch {
        self.branch
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    #[must_use]
    pub const fn assertion_digest(&self) -> Sha256Digest {
        self.assertion_digest
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub const fn key_generation(&self) -> u64 {
        self.key_generation
    }

    /// Returns `true` strictly when BOTH the authentication branch AND the
    /// `(issuer, subject, tenant)` tuple match exactly.
    #[must_use]
    pub fn same_principal_and_branch(&self, other: &Self) -> bool {
        self.branch == other.branch
            && self.issuer == other.issuer
            && self.subject == other.subject
            && self.tenant == other.tenant
    }
}

impl fmt::Debug for NormalizedEnterpriseIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NormalizedEnterpriseIdentity")
            .field("branch", &self.branch)
            .field("key_generation", &self.key_generation)
            .finish_non_exhaustive()
    }
}

/// Independent readiness report for the OIDC and SAML enterprise auth branches.
///
/// Readiness of one branch never implies or masks readiness of the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnterpriseBranchReadiness {
    oidc_ready: bool,
    saml_ready: bool,
    oidc_status: &'static str,
    saml_status: &'static str,
}

impl EnterpriseBranchReadiness {
    /// Builds an explicit per-branch readiness snapshot.
    #[must_use]
    pub const fn new(
        oidc_ready: bool,
        oidc_status: &'static str,
        saml_ready: bool,
        saml_status: &'static str,
    ) -> Self {
        Self {
            oidc_ready,
            saml_ready,
            oidc_status,
            saml_status,
        }
    }

    #[must_use]
    pub const fn oidc_ready(self) -> bool {
        self.oidc_ready
    }

    #[must_use]
    pub const fn saml_ready(self) -> bool {
        self.saml_ready
    }

    #[must_use]
    pub const fn oidc_status(self) -> &'static str {
        self.oidc_status
    }

    #[must_use]
    pub const fn saml_status(self) -> &'static str {
        self.saml_status
    }

    #[must_use]
    pub const fn is_branch_ready(self, branch: EnterpriseAuthBranch) -> bool {
        match branch {
            EnterpriseAuthBranch::Oidc => self.oidc_ready,
            EnterpriseAuthBranch::Saml => self.saml_ready,
        }
    }

    #[must_use]
    pub const fn both_ready(self) -> bool {
        self.oidc_ready && self.saml_ready
    }

    #[must_use]
    pub const fn any_ready(self) -> bool {
        self.oidc_ready || self.saml_ready
    }
}

/// Owned tenant policy for SAML assertions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SamlTenantPolicy {
    /// Reject any SAML assertion carrying the configured tenant attribute.
    SingleTenant,
    /// Require the configured tenant attribute to match this exact Unicode value.
    Exact(String),
}

impl SamlTenantPolicy {
    fn as_expectation(&self) -> TenantExpectation<'_> {
        match self {
            Self::SingleTenant => TenantExpectation::SingleTenant,
            Self::Exact(value) => TenantExpectation::Exact(value),
        }
    }
}

/// Operator configuration for admitting one SAML 2.0 IdP into enterprise token exchange.
#[derive(Clone)]
pub struct SamlIdentityProviderConfiguration {
    /// Exact IdP SAML `entityID` (must match `EnterpriseProfile::idp_issuer()` when bound).
    pub entity_id: String,
    /// Expected `<saml:Audience>` in signed SAML assertions.
    pub expected_audience: String,
    /// Expected `<saml:SubjectConfirmationData/@Recipient>` (and Response `@Destination`).
    pub expected_acs_recipient: String,
    /// Operator-pinned SHA-256 digest of the exact trusted `<md:EntityDescriptor>` XML bytes.
    pub pinned_metadata_digest: Sha256Digest,
    /// Independently imported SAML RSA verification keys (distinct from OIDC/ID-JAG keys).
    pub verification_keys: SamlVerificationKeys,
    /// Require at least one signing cert in metadata to match a pinned cert SHA-256 in `verification_keys`.
    pub require_metadata_cert_pin_match: bool,
    /// Tenancy expectation enforced on every verified SAML assertion.
    pub tenant: SamlTenantPolicy,
    /// Optional SAML Attribute `@Name` for tenant extraction (defaults to `"tenant"`).
    pub tenant_attribute_name: Option<String>,
    /// Optional maximum authentication age enforced against `@AuthnInstant`.
    pub max_authentication_age: Option<Duration>,
    /// Bounded lifetime and clock-skew policy.
    pub time_policy: JwtTimePolicy,
    /// Nonzero operator policy generation.
    pub policy_generation: u64,
    /// Response policy applied to the subsequent ID-JAG exchange response.
    pub response_policy: EnterpriseResponsePolicy,
}

/// Immutable, metadata-pinned SAML 2.0 Identity Provider policy.
#[derive(Clone)]
pub struct SamlIdentityProviderPolicy {
    config: SamlIdentityProviderConfiguration,
    metadata: AdmittedSamlIdpMetadata,
}

impl SamlIdentityProviderPolicy {
    /// Validates and pins an `<md:EntityDescriptor>` metadata document against
    /// `config.pinned_metadata_digest` and `config.verification_keys`.
    pub fn from_metadata_document(
        config: SamlIdentityProviderConfiguration,
        metadata_xml: &[u8],
        now: SystemTime,
    ) -> Result<Self, SamlExchangeError> {
        if config.policy_generation == 0
            || config.verification_keys.issuer() != config.entity_id
            || validate_saml_entity_id(&config.entity_id).is_err()
        {
            return Err(SamlExchangeError::InvalidConfiguration);
        }
        let static_expectations = SamlAssertionExpectations {
            audience: &config.expected_audience,
            recipient: &config.expected_acs_recipient,
            in_response_to: None,
            tenant: config.tenant.as_expectation(),
            tenant_attribute_name: config.tenant_attribute_name.as_deref(),
            max_authentication_age: config.max_authentication_age,
            time: config.time_policy,
        };
        if validate_saml_expectations(&static_expectations).is_err() {
            return Err(SamlExchangeError::InvalidConfiguration);
        }
        let actual_digest = sha256_bounded(metadata_xml, MAX_SAML_METADATA_BYTES)
            .map_err(|_| SamlExchangeError::Verification(SamlVerificationError::TooLarge))?;
        if actual_digest != config.pinned_metadata_digest {
            return Err(SamlExchangeError::MetadataDrift);
        }
        let metadata = admit_saml_idp_metadata(metadata_xml, &config.entity_id, now)
            .map_err(SamlExchangeError::Verification)?;

        if config.require_metadata_cert_pin_match {
            let matched = metadata
                .signing_cert_sha256s()
                .iter()
                .any(|cert_digest| config.verification_keys.contains_cert_pin(*cert_digest));
            if !matched {
                return Err(SamlExchangeError::MetadataKeyPinMismatch);
            }
        }
        Ok(Self { config, metadata })
    }

    /// Re-verifies that candidate metadata bytes match the exact pinned digest
    /// and have not expired (`validUntil`).
    pub fn verify_metadata_unchanged(
        &self,
        candidate_metadata_xml: &[u8],
        now: SystemTime,
    ) -> Result<(), SamlExchangeError> {
        let actual = sha256_bounded(candidate_metadata_xml, MAX_SAML_METADATA_BYTES)
            .map_err(|_| SamlExchangeError::Verification(SamlVerificationError::TooLarge))?;
        if actual != self.config.pinned_metadata_digest {
            return Err(SamlExchangeError::MetadataDrift);
        }
        let _ = admit_saml_idp_metadata(candidate_metadata_xml, &self.config.entity_id, now)
            .map_err(SamlExchangeError::Verification)?;
        Ok(())
    }

    #[must_use]
    pub fn entity_id(&self) -> &str {
        &self.config.entity_id
    }

    #[must_use]
    pub fn expected_audience(&self) -> &str {
        &self.config.expected_audience
    }

    #[must_use]
    pub fn expected_acs_recipient(&self) -> &str {
        &self.config.expected_acs_recipient
    }

    #[must_use]
    pub const fn metadata_digest(&self) -> Sha256Digest {
        self.metadata.metadata_digest()
    }

    #[must_use]
    pub const fn policy_generation(&self) -> u64 {
        self.config.policy_generation
    }

    #[must_use]
    pub const fn admitted_metadata(&self) -> &AdmittedSamlIdpMetadata {
        &self.metadata
    }

    #[must_use]
    pub const fn time_policy(&self) -> JwtTimePolicy {
        self.config.time_policy
    }

    fn expectations<'a>(
        &'a self,
        in_response_to: Option<&'a str>,
    ) -> SamlAssertionExpectations<'a> {
        SamlAssertionExpectations {
            audience: &self.config.expected_audience,
            recipient: &self.config.expected_acs_recipient,
            in_response_to,
            tenant: self.config.tenant.as_expectation(),
            tenant_attribute_name: self.config.tenant_attribute_name.as_deref(),
            max_authentication_age: self.config.max_authentication_age,
            time: self.config.time_policy,
        }
    }

    fn check_metadata_not_expired(&self, now: SystemTime) -> Result<(), SamlExchangeError> {
        if let Some(valid_until) = self.metadata.valid_until() {
            if now >= valid_until {
                return Err(SamlExchangeError::Verification(
                    SamlVerificationError::Expired,
                ));
            }
        }
        Ok(())
    }

    /// Cryptographically verifies a SAML `<saml:Assertion>` or `<samlp:Response>`
    /// against this policy without reserving replay state.
    pub fn verify_assertion(
        &self,
        xml: &[u8],
        in_response_to: Option<&str>,
        now: SystemTime,
    ) -> Result<VerifiedSamlAssertion, SamlExchangeError> {
        self.check_metadata_not_expired(now)?;
        let exp = self.expectations(in_response_to);
        verify_saml_assertion(xml, &self.config.verification_keys, &exp, now)
            .map_err(SamlExchangeError::Verification)
    }

    /// Verifies a standalone `<saml:Assertion>`, atomically reserves it in
    /// `replay_guard` (refusing any duplicate assertion ID or digest), binds it
    /// to `profile`, and returns a one-shot `VerifiedSamlAssertionGrant` ready
    /// for RFC 8693 SAML-to-ID-JAG exchange.
    pub fn admit_assertion_grant(
        &self,
        profile: &EnterpriseProfile,
        assertion_xml: &[u8],
        in_response_to: Option<&str>,
        replay_guard: &SamlAssertionReplayGuard,
        now: SystemTime,
    ) -> Result<VerifiedSamlAssertionGrant, SamlExchangeError> {
        self.check_metadata_not_expired(now)?;
        if profile.idp_issuer() != self.config.entity_id {
            return Err(SamlExchangeError::ProfileMismatch);
        }
        let exp = self.expectations(in_response_to);
        let assertion = verify_standalone_saml_assertion(
            assertion_xml,
            &self.config.verification_keys,
            &exp,
            now,
        )
        .map_err(SamlExchangeError::Verification)?;

        if assertion.not_on_or_after() <= now {
            return Err(SamlExchangeError::AssertionExpired);
        }

        let retain_until = assertion
            .not_on_or_after()
            .checked_add(self.config.time_policy.clock_skew())
            .ok_or(SamlExchangeError::Verification(
                SamlVerificationError::InvalidTime,
            ))?;
        replay_guard.record_once(&assertion, retain_until, now)?;

        let identity = NormalizedEnterpriseIdentity::from_saml(&assertion);
        let encoded_subject_token =
            SecretString::from_string(URL_SAFE_NO_PAD.encode(assertion_xml));

        Ok(VerifiedSamlAssertionGrant {
            encoded_subject_token,
            assertion,
            identity,
            profile: profile.clone(),
            response_policy: self.config.response_policy,
            policy_generation: self.config.policy_generation,
            metadata_valid_until: self.metadata.valid_until(),
        })
    }
}

impl fmt::Debug for SamlIdentityProviderPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlIdentityProviderPolicy")
            .field("policy_generation", &self.config.policy_generation)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct ReplayState {
    by_id: BTreeMap<(String, String), SystemTime>,
    by_digest: BTreeMap<[u8; 32], SystemTime>,
}

/// Bounded in-process one-use replay guard for verified SAML 2.0 assertions.
///
/// Retains both `(issuer, assertion_id)` and canonical `assertion_digest`
/// through `not_on_or_after + clock_skew`. Never evicts unexpired entries;
/// fails closed with `SamlExchangeError::ReplayCapacityExhausted` if full.
pub struct SamlAssertionReplayGuard {
    max_entries: usize,
    state: Mutex<ReplayState>,
}

impl SamlAssertionReplayGuard {
    /// Creates a bounded replay guard (capped at `MAX_SAML_REPLAY_ENTRIES`).
    pub fn new(max_entries: usize) -> Result<Self, SamlExchangeError> {
        if max_entries == 0 || max_entries > MAX_SAML_REPLAY_ENTRIES {
            return Err(SamlExchangeError::InvalidConfiguration);
        }
        Ok(Self {
            max_entries,
            state: Mutex::new(ReplayState::default()),
        })
    }

    /// Atomically checks and reserves one verified SAML assertion until `retain_until`.
    pub fn record_once(
        &self,
        assertion: &VerifiedSamlAssertion,
        retain_until: SystemTime,
        now: SystemTime,
    ) -> Result<(), SamlExchangeError> {
        if retain_until <= now || retain_until == UNIX_EPOCH {
            return Err(SamlExchangeError::AssertionExpired);
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Evict only strictly expired entries.
        guard.by_id.retain(|_, exp| *exp > now);
        guard.by_digest.retain(|_, exp| *exp > now);

        let id_key = (
            assertion.issuer().to_owned(),
            assertion.assertion_id().to_owned(),
        );
        let digest_key = assertion.assertion_digest().into_bytes();

        if guard.by_id.contains_key(&id_key) || guard.by_digest.contains_key(&digest_key) {
            return Err(SamlExchangeError::ReplayDetected);
        }
        if guard.by_id.len() >= self.max_entries || guard.by_digest.len() >= self.max_entries {
            return Err(SamlExchangeError::ReplayCapacityExhausted);
        }
        guard.by_id.insert(id_key, retain_until);
        guard.by_digest.insert(digest_key, retain_until);
        Ok(())
    }

    /// Number of currently active (non-evicted) assertion reservations.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_id
            .len()
    }
}

impl fmt::Debug for SamlAssertionReplayGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlAssertionReplayGuard")
            .field("max_entries", &self.max_entries)
            .field("active_count", &self.active_count())
            .finish()
    }
}

/// One-shot, replay-fenced verified SAML 2.0 assertion grant ready for RFC 8693
/// token exchange into an ID-JAG.
///
/// Intentionally non-`Clone` and exposes no raw XML, base64 token, or bearer
/// header conversion.
pub struct VerifiedSamlAssertionGrant {
    encoded_subject_token: SecretString,
    assertion: VerifiedSamlAssertion,
    identity: NormalizedEnterpriseIdentity,
    profile: EnterpriseProfile,
    response_policy: EnterpriseResponsePolicy,
    policy_generation: u64,
    metadata_valid_until: Option<SystemTime>,
}

impl VerifiedSamlAssertionGrant {
    #[must_use]
    pub const fn assertion(&self) -> &VerifiedSamlAssertion {
        &self.assertion
    }

    #[must_use]
    pub const fn identity(&self) -> &NormalizedEnterpriseIdentity {
        &self.identity
    }

    #[must_use]
    pub const fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    pub(super) const fn profile(&self) -> &EnterpriseProfile {
        &self.profile
    }

    pub(super) const fn response_policy(&self) -> EnterpriseResponsePolicy {
        self.response_policy
    }

    pub(super) const fn metadata_valid_until(&self) -> Option<SystemTime> {
        self.metadata_valid_until
    }
}

impl fmt::Debug for VerifiedSamlAssertionGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedSamlAssertionGrant")
            .field("branch", &EnterpriseAuthBranch::Saml)
            .field("policy_generation", &self.policy_generation)
            .finish_non_exhaustive()
    }
}

/// One-shot state returned alongside a built RFC 8693 SAML-to-ID-JAG request,
/// binding the eventual signed ID-JAG response back to its SAML provenance.
pub struct PendingSamlIdJagExchange {
    profile: EnterpriseProfile,
    response_policy: EnterpriseResponsePolicy,
    requested_scopes: RequestedEnterpriseScopeSet,
    saml_identity: NormalizedEnterpriseIdentity,
    saml_policy_generation: u64,
}

impl PendingSamlIdJagExchange {
    #[must_use]
    pub const fn saml_identity(&self) -> &NormalizedEnterpriseIdentity {
        &self.saml_identity
    }

    #[must_use]
    pub fn requested_scopes(&self) -> &RequestedEnterpriseScopeSet {
        &self.requested_scopes
    }

    /// Consumes this pending exchange while cryptographically verifying the
    /// IdP's returned signed ID-JAG via `EnterpriseProfile::admit_id_jag_response`
    /// and enforcing that granted scopes do not exceed the SAML exchange request.
    pub fn admit_id_jag_response(
        self,
        response: EnterpriseTokenResponse<'_>,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<SamlExchangedIdJag>, SamlExchangeError> {
        let tenant_matches = match (self.saml_identity.tenant(), idp_tenant) {
            (None, TenantExpectation::SingleTenant) => true,
            (Some(actual), TenantExpectation::Exact(expected)) => actual == expected,
            _ => false,
        };
        if !tenant_matches {
            return Err(SamlExchangeError::ProfileMismatch);
        }
        let outcome = self
            .profile
            .admit_id_jag_response(
                response,
                id_jag_keys,
                idp_tenant,
                resource_tenant,
                self.response_policy,
                received_at,
            )
            .map_err(SamlExchangeError::ResponseRejected)?;
        match outcome {
            EnterpriseResponseOutcome::Success { value, cache } => {
                // Enforce narrowed SAML exchange scope subset if override narrowed profile scopes.
                if !value
                    .granted_scopes()
                    .iter()
                    .all(|s| self.requested_scopes.as_slice().contains(s))
                {
                    return Err(SamlExchangeError::ScopeExpansion);
                }
                Ok(EnterpriseResponseOutcome::Success {
                    value: SamlExchangedIdJag {
                        id_jag: value,
                        saml_identity: self.saml_identity,
                        saml_policy_generation: self.saml_policy_generation,
                    },
                    cache,
                })
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                Ok(EnterpriseResponseOutcome::Denied { denial, cache })
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                Ok(EnterpriseResponseOutcome::StepUpRequired { requirement, cache })
            }
        }
    }
}

/// Verified ID-JAG response paired with its immutable SAML 2.0 branch provenance.
///
/// The inner `EnterpriseIdJagResponse` feeds directly into the existing
/// second-stage Resource-AS exchange (`admit_access_token_response`), while
/// preserving explicit `EnterpriseAuthBranch::Saml` identity tagging.
pub struct SamlExchangedIdJag {
    id_jag: EnterpriseIdJagResponse,
    saml_identity: NormalizedEnterpriseIdentity,
    saml_policy_generation: u64,
}

impl SamlExchangedIdJag {
    #[must_use]
    pub const fn id_jag(&self) -> &EnterpriseIdJagResponse {
        &self.id_jag
    }

    #[must_use]
    pub const fn saml_identity(&self) -> &NormalizedEnterpriseIdentity {
        &self.saml_identity
    }

    #[must_use]
    pub const fn saml_policy_generation(&self) -> u64 {
        self.saml_policy_generation
    }

    /// Consumes this wrapper and returns the underlying `EnterpriseIdJagResponse`
    /// together with its SAML `NormalizedEnterpriseIdentity` provenance.
    #[must_use]
    pub fn into_parts(self) -> (EnterpriseIdJagResponse, NormalizedEnterpriseIdentity) {
        (self.id_jag, self.saml_identity)
    }
}

impl fmt::Debug for SamlExchangedIdJag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlExchangedIdJag")
            .field("saml_identity", &self.saml_identity)
            .field("saml_policy_generation", &self.saml_policy_generation)
            .finish_non_exhaustive()
    }
}

/// Consumes a one-shot `VerifiedSamlAssertionGrant` and builds the confidential
/// RFC 8693 SAML-to-ID-JAG `application/x-www-form-urlencoded` token-exchange
/// `GuardedHttpRequest` (`subject_token_type=urn:ietf:params:oauth:token-type:saml2`,
/// `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`).
pub fn build_saml_to_id_jag_exchange_request(
    grant: VerifiedSamlAssertionGrant,
    profile: &EnterpriseProfile,
    client_secret: &EnterpriseClientSecret,
    requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
    now: SystemTime,
) -> Result<(GuardedHttpRequest, PendingSamlIdJagExchange), SamlExchangeError> {
    build_saml_to_id_jag_exchange_request_with_secret(
        grant,
        profile,
        client_secret.as_str(),
        requested_scopes_override,
        now,
    )
}

pub(super) fn build_saml_to_id_jag_exchange_request_with_secret(
    grant: VerifiedSamlAssertionGrant,
    profile: &EnterpriseProfile,
    client_secret: &str,
    requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
    now: SystemTime,
) -> Result<(GuardedHttpRequest, PendingSamlIdJagExchange), SamlExchangeError> {
    if grant.profile != *profile {
        return Err(SamlExchangeError::ProfileMismatch);
    }
    if grant.metadata_valid_until.is_some_and(|exp| now >= exp) {
        return Err(SamlExchangeError::Verification(
            SamlVerificationError::Expired,
        ));
    }
    if now >= grant.assertion.not_on_or_after() {
        return Err(SamlExchangeError::AssertionExpired);
    }

    let effective_scopes = if let Some(override_scopes) = requested_scopes_override {
        let allowed = profile.requested_scopes().as_slice();
        if (!allowed.is_empty() && override_scopes.as_slice().is_empty())
            || !override_scopes
                .as_slice()
                .iter()
                .all(|s| allowed.contains(s))
        {
            return Err(SamlExchangeError::ScopeExpansion);
        }
        override_scopes.clone()
    } else {
        profile.requested_scopes().clone()
    };

    let scope_wire = effective_scopes.as_wire_value();
    let mut fields: Vec<(&str, &str)> = vec![
        ("grant_type", TOKEN_EXCHANGE_GRANT),
        ("requested_token_type", ID_JAG_TOKEN_TYPE),
        ("subject_token_type", SAML2_TOKEN_TYPE),
        ("subject_token", grant.encoded_subject_token.as_str()),
        ("audience", profile.resource_as_issuer()),
        ("resource", profile.resource().as_str()),
    ];
    if let Some(ref scope) = scope_wire {
        fields.push(("scope", scope.as_str()));
    }

    let request = build_confidential_token_request_with_limit(
        profile.idp_authentication(),
        profile.idp_client_id(),
        client_secret,
        &mut fields,
        MAX_SAML_EXCHANGE_FORM_BYTES,
    )
    .map_err(SamlExchangeError::ExchangeEncoding)?;

    let pending = PendingSamlIdJagExchange {
        profile: grant.profile,
        response_policy: grant.response_policy,
        requested_scopes: effective_scopes,
        saml_identity: grant.identity,
        saml_policy_generation: grant.policy_generation,
    };
    Ok((request, pending))
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use fastmcp_protocol::jose::enterprise::verify_oidc_id_token;
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    use serde_json::json;

    use super::*;
    use crate::http_auth::enterprise::response::tests::profile as enterprise_profile;

    // Dedicated SAML test RSA-2048 keypair (distinct from OIDC/ID-JAG RFC 7515 test key).
    const SAML_PRIVATE_KEY_PKCS8: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3wxLvB3SX9fKLLBY8rXXENHK3d78DfxpG7Uq1q9RbtvOHs2m/iU4p0xqHeD35ZG4FGXdzhQWtfp4ydwdqd098z5JHMWyR5naVmF37sykkkNSyBKA6eRYfurtlep9GVlrjpTbqEvo6777nSL9Ozq6hUzU4fPdmk8U1yZ/prSbiDbUcH8HgrgoOHfBM0vg9bM8EVtpKJtwjc1sAfG96k2TEB5tRSCaolhkpMpXdHF6zCZukHvK1DrLVpUvYlgrPfIfucb/8Ws4WxNMOg7M36actazuged0lVpNpbRNHIg+Wss+wUsRKgXhDCAlmWivcyhoLM+Jj5dnWZpeqNE4J6cXBAgMBAAECgf9ofHL3lrWk8iPHHnpGZhrgRTI1P9FMm6jFS4d/ZQSKYax3LHyke94FyhL7lFMoywIDxEc3WBuyWpx49VUyJET+Ish50pB5JSGoTcqio2xxbiiCUD8LAG6j+/kx6ldGFzP23Koszj2Z5VgXCjY9CSgicr2AMQ47NSqdOtfCdsH1Jf4A2D8U6sLFR1FDKZVie5SiZC41/91897QyySDdxEO2bbxb4ZA47EBF+dfQyEXtXDJ34oBrncVepELv9B5hWu+Z4Uf5DK78Ww8NiU1U+bLVIL5yreK/UaHgVgEJQepTKAzTr4OMT0ZXTAZT5OfoMKmWbq6iQ5mukU8rLUg1xLECgYEA8g2q98V+XvyZQ5kFI/Skj6bxwbRw+mr0SbrWoCSP0VOV4gQ5ED7VnPwGFW8GPR3nqA4Rdx9qul7kttHQnEpbYgk4A2NTRzgqWeu0dfOS2+u+UB44SstamiZfxbNKzLHayJzPMZSZMq2fJhNs8FQtGa3ES3qRJavSOtB34meI4HECgYEAwlmY9AEthueuEaU4ZDHNeYaNwv+TO8QAixl6lj2vztTmVAAFOL7aXNWb+WCQ3SyyDkSty/Kk19e+e5s496keZLxUbyTsboP2LTu0H+45gIUkDAVp/ACXK5dOJT4Vj3jjPUuY9R3CxXvIUEDuzN2hmxTVOq7y53u71sYx5mRn4lECgYEAmNq8vp7/AKjveFqnfl89lGHOhY6XUew8vFq6soKkN4JbQlF8X5/ucaZNiTeFbw71fZD0wo8abPsD39d7r1bdgnlj3+/XZUA4rnREj7/zW+HxWtLapZDpdDMLg+OHNuCR0uIDjcHTRMeTmw3lW5csq+yp6yhJhMqOhgmjy1uqemECgYEAtNeWQYZPDLbL/FNW87R709bmVkpmgDhToRtmPCLOUpE8eXFDapf8rGF/rz6xzXxnemthpOL1jHqOHopDKgBN7cJodrtO3U8hZNmnNAcBrps0/ZKUGg+ams9BwdnRSh1cpY6Ql5THxeb2b+bbzfl1BM8P0nk0QT2bfbASgqVvHOECgYEA2D+89N+YGmI052k8Ow/QBjB/IBhO90syi3TvinbK4B2Y1wQDqt7f50lPvWzoUYFH0cq8RlroCou71gkiBxFnd7BFHVDFuyA24o7sPctQ322KMty/eSHXwQugJRRylNBXFvJXrIhfdiV+OvZ9NVXTESeVT0x5eGAI+1QTdjZCKiQ=";
    const SAML_MODULUS_B64URL: &str = "t8MS7wd0l_XyiywWPK11xDRyt3e_A38aRu1KtavUW7bzh7Npv4lOKdMah3g9-WRuBRl3c4UFrX6eMncHandPfM-SRzFskeZ2lZhd-7MpJJDUsgSgOnkWH7q7ZXqfRlZa46U26hL6Ou--50i_Ts6uoVM1OHz3ZpPFNcmf6a0m4g21HB_B4K4KDh3wTNL4PWzPBFbaSibcI3NbAHxvepNkxAebUUgmqJYZKTKV3RxeswmbpB7ytQ6y1aVL2JYKz3yH7nG__FrOFsTTDoOzN-mnLWs7oHndJVaTaW0TRyIPlrLPsFLESoF4QwgJZlor3MoaCzPiY-XZ1maXqjROCenFwQ";

    // Separate keypair for ID-JAG JWT verification (proving distinct key authority!).
    const ID_JAG_PRIVATE_KEY_PKCS8: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCY2wvRBbfWvU+0NMSMlm+FPpoUnUgNPvq0bNVdGsOuQ9VUEAdwttd0Ieca2xjKpNoe/Qd7l1IRth2X6aEQWaXVvlKfjz0UWbJ0LVUJwit+rHSxq0Oxb/0fRtAJKudeLZ1n0ME8t62oFDuSIl8Vkg1sSQoIUXwhfZ7lCu+4YU8rcH83d4PxBMu9BwDPQN1tuaD7rYuxRsqXBM9zbsKseZpVCs1K3b2TbkqZTU/JrbnVZuGuni1z95g368kIzuPtvSn/bLkQnY0qQYadjb3dV7BXj+IDZtKaIVvrqwN9aU4PGKk8O7gtlbA6JkttgCgIQxy8EH+jnxFGWXJRRHL35wDvAgMBAAECggEAFQ7dpTbedCJciqetCZk9VTlMoi5mMLz5GPDYFsg10RozQi4lzZdtkz2LHci1X6WFDzkuALmAwEPl9nm54LYZAfCtvUxPI9s/mdXCSLfhT3A+xgNMLh5kMXI1/YKq9pneJ4vmMzvdcVxoNeJaVcRrPlHJpLUPyXq0ReWoei7zEzlpKyy+iJe3HKYlRVuEw73np6SLKXiEs4XoyXpqtRhhkoGv3TcBmZBFtdQKIPwC3Xpj3YxtXBmMlC6/rCI/pZh88W2I/u01GMfRySvcj1RCScjme7i/Jx72uWyaEfACgNiv9wps+EoYliZP86IrQcLECRIxEta8vtSYMZV6wTQjsQKBgQDIFDvBPWjvYG3NVb157CGkn6UftDbHaShr6j/+HLJ66/EK57tvzxwEAOm1JC1mW0A5mLkIO94jywjcj8WLlaeZmwZjRdeuu6cKNkFjGLsZvpzf2NSaKBhh/LGVN2Lrqr4H7lb8HW0BgARkOUYNF6647lSi0t/NjFlHw3OCsh58SwKBgQDDk/P55cUKE7/XL8Ul3c0en8ZVeZWEh45ZdYvgpWP/IyTE5QcnvL64+RVxQhtLjW8cTSiQjY1KX9Mk31v+gPK62aPVKiaEm0N6uxqqtjjsxhyucn/D+G4qyT6hEZ/ONTvG1X2jgc9SwhpR/Lmd6z+ZDq1hAs6Wa2JHwPBANj0fbQKBgQCgt8AYReAZCXiqTIlbeta7ipH1mam3HT2fEhg9Y4frPcPuYp8p/VAf1yvkmh7t7bb1jTx05MJYNiv0IHkq2xg6R1EmRWAvuAVCKrrzg1YoI/mXxnFhM3wCmh18I3WOoSTs8gNlma2KWu8sIuWmdrOfUbMi6Alm76p3/wS2o6XhaQKBgHneBofwAdCer8qhrKJEzFzJyGdYhK95XF0oHsoTpPTFbFL4N3YuaVWPeCoDvEhe0B59gcpZOfJfNY1jVMqIhTejCDB6vFei+/BNCHfZZi074YFePXjao6MrlUf+WGrAxwfF3iz1ZT+3TXlLFkpt3Uo9WBH8EsiuDyaQ9eO9KGcdAoGAHBD48RH14kGmEgdrn8nNJ/U+E13OGaFNCBmMSJJ5/bKn9Kd0rvMMtQZOKKoMQlave6AFKgoDLpfGr6HcjZ3JDcB7CsKTn435ZCs+aBUKSqh+uTTm1YmVDHEyGovtLWZwg8NaGTBKgLrwzJt9kG5Eaje7bManLoIXPmxDYiCfnlE=";
    const ID_JAG_MODULUS_B64URL: &str = "mNsL0QW31r1PtDTEjJZvhT6aFJ1IDT76tGzVXRrDrkPVVBAHcLbXdCHnGtsYyqTaHv0He5dSEbYdl-mhEFml1b5Sn489FFmydC1VCcIrfqx0satDsW_9H0bQCSrnXi2dZ9DBPLetqBQ7kiJfFZINbEkKCFF8IX2e5QrvuGFPK3B_N3eD8QTLvQcAz0Ddbbmg-62LsUbKlwTPc27CrHmaVQrNSt29k25KmU1Pya251Wbhrp4tc_eYN-vJCM7j7b0p_2y5EJ2NKkGGnY293VewV4_iA2bSmiFb66sDfWlODxipPDu4LZWwOiZLbYAoCEMcvBB_o58RRllyUURy9-cA7w";

    const IDP_ISSUER: &str = "https://idp.example";
    const ACS_RECIPIENT: &str = "https://client.example/saml/acs";
    const CERT_DER: &[u8] = b"PINNED-IDP-SAML-SIGNING-CERT-DER-V1";
    // Epoch 2_000_000_000 == 2033-05-18T03:33:20Z
    const NOW_SECS: u64 = 2_000_000_000;
    const ISSUE_ISO: &str = "2033-05-18T03:32:20Z";
    const NOT_BEFORE_ISO: &str = "2033-05-18T03:32:00Z";
    const NOT_AFTER_ISO: &str = "2033-05-18T03:38:20Z";
    const AUTHN_ISO: &str = "2033-05-18T03:32:10Z";

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW_SECS)
    }

    fn saml_metadata_xml() -> Vec<u8> {
        let cert_b64 = BASE64_STANDARD.encode(CERT_DER);
        format!(
            concat!(
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{issuer}" validUntil="2034-01-01T00:00:00Z">"#,
                r#"<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
                r#"<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/saml/sso"/>"#,
                r#"</md:IDPSSODescriptor>"#,
                r#"</md:EntityDescriptor>"#
            ),
            issuer = IDP_ISSUER,
            cert = cert_b64,
        )
        .into_bytes()
    }

    fn saml_keys() -> SamlVerificationKeys {
        let cert_pin = sha256_bounded(CERT_DER, 16 * 1024).unwrap();
        SamlVerificationKeys::from_rsa_components(
            IDP_ISSUER,
            41,
            &[SamlRsaKeySpec {
                key_id: "saml-key-1".to_owned(),
                modulus: URL_SAFE_NO_PAD.decode(SAML_MODULUS_B64URL).unwrap(),
                exponent: vec![0x01, 0x00, 0x01],
                cert_sha256: Some(cert_pin),
            }],
        )
        .unwrap()
    }

    fn saml_policy(metadata: &[u8]) -> SamlIdentityProviderPolicy {
        let digest = sha256_bounded(metadata, MAX_SAML_METADATA_BYTES).unwrap();
        let cfg = SamlIdentityProviderConfiguration {
            entity_id: IDP_ISSUER.to_owned(),
            expected_audience: "https://as.example".to_owned(),
            expected_acs_recipient: ACS_RECIPIENT.to_owned(),
            pinned_metadata_digest: digest,
            verification_keys: saml_keys(),
            require_metadata_cert_pin_match: true,
            tenant: SamlTenantPolicy::SingleTenant,
            tenant_attribute_name: None,
            max_authentication_age: Some(Duration::from_secs(300)),
            time_policy: JwtTimePolicy::oidc_default(),
            policy_generation: 7,
            response_policy: EnterpriseResponsePolicy::default(),
        };
        SamlIdentityProviderPolicy::from_metadata_document(cfg, metadata, now()).unwrap()
    }

    fn sign_saml_assertion_xml(assertion_id: &str, subject: &str) -> Vec<u8> {
        let cert_b64 = BASE64_STANDARD.encode(CERT_DER);
        // Canonical attribute ordering so Exc-C14N matches exact bytes.
        let unsigned = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" IssueInstant="{issue}" Version="2.0">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject>"#,
                r#"<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{subject}</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData InResponseTo="_authn_req_1" NotOnOrAfter="{not_after}" Recipient="{recipient}"></saml:SubjectConfirmationData>"#,
                r#"</saml:SubjectConfirmation>"#,
                r#"</saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>https://as.example</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}" SessionIndex="saml-sess-9">"#,
                r#"<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>"#,
                r#"</saml:AuthnStatement>"#,
                r#"</saml:Assertion>"#
            ),
            id = assertion_id,
            issue = ISSUE_ISO,
            issuer = IDP_ISSUER,
            subject = subject,
            not_after = NOT_AFTER_ISO,
            recipient = ACS_RECIPIENT,
            not_before = NOT_BEFORE_ISO,
            authn = AUTHN_ISO,
        );
        let digest = sha256_bounded(unsigned.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
        let digest_b64 = BASE64_STANDARD.encode(digest.as_bytes());
        let signed_info = format!(
            concat!(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>"#,
                r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>"#,
                r##"<ds:Reference URI="#{id}">"##,
                r#"<ds:Transforms>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>"#,
                r#"<ds:DigestValue>{digest_b64}</ds:DigestValue>"#,
                r#"</ds:Reference>"#,
                r#"</ds:SignedInfo>"#
            ),
            id = assertion_id,
            digest_b64 = digest_b64,
        );
        let key_pair =
            RsaKeyPair::from_pkcs8(&BASE64_STANDARD.decode(SAML_PRIVATE_KEY_PKCS8).unwrap())
                .unwrap();
        let mut sig = vec![0u8; key_pair.public().modulus_len()];
        key_pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed_info.as_bytes(),
                &mut sig,
            )
            .unwrap();
        let sig_b64 = BASE64_STANDARD.encode(&sig);
        let sig_block = format!(
            concat!(
                r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"{signed_info}"#,
                r#"<ds:SignatureValue>{sig_b64}</ds:SignatureValue>"#,
                r#"<ds:KeyInfo><ds:KeyName>saml-key-1</ds:KeyName><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#,
                r#"</ds:Signature>"#
            ),
            signed_info = signed_info,
            sig_b64 = sig_b64,
            cert = cert_b64,
        );
        let pos = unsigned.find("</saml:Issuer>").unwrap() + "</saml:Issuer>".len();
        let mut out = String::with_capacity(unsigned.len() + sig_block.len());
        out.push_str(&unsigned[..pos]);
        out.push_str(&sig_block);
        out.push_str(&unsigned[pos..]);
        out.into_bytes()
    }

    fn sign_rs256_jwt(
        pkcs8_b64: &str,
        header: &serde_json::Value,
        claims: &serde_json::Value,
    ) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h}.{c}");
        let kp = RsaKeyPair::from_pkcs8(&BASE64_STANDARD.decode(pkcs8_b64).unwrap()).unwrap();
        let mut sig = vec![0u8; kp.public().modulus_len()];
        kp.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut sig,
        )
        .unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig))
    }

    fn id_jag_keys_for_profile(profile: &EnterpriseProfile) -> IdJagVerificationKeys {
        let jwks = format!(
            r#"{{"keys":[{{"kty":"RSA","alg":"RS256","use":"sig","kid":"id-jag-key-1","n":"{ID_JAG_MODULUS_B64URL}","e":"AQAB"}}]}}"#
        );
        IdJagVerificationKeys::from_trusted_jwks(
            profile.idp_issuer(),
            profile.id_jag_key_generation(),
            jwks.as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn metadata_pinning_detects_single_byte_drift_and_cert_pin_mismatch() {
        let md = saml_metadata_xml();
        let policy = saml_policy(&md);
        policy
            .verify_metadata_unchanged(&md, now())
            .expect("unchanged metadata must pass");

        // Planted negative: 1-byte drift in metadata whitespace/content fails MetadataDrift!
        let mut drifted = md.clone();
        drifted.push(b' ');
        assert_eq!(
            policy
                .verify_metadata_unchanged(&drifted, now())
                .unwrap_err(),
            SamlExchangeError::MetadataDrift
        );

        // Planted negative: wrong pinned cert SHA-256 fails MetadataKeyPinMismatch!
        let wrong_pin = sha256_bounded(b"OTHER-CERT", 1024).unwrap();
        let bad_keys = SamlVerificationKeys::from_rsa_components(
            IDP_ISSUER,
            41,
            &[SamlRsaKeySpec {
                key_id: "saml-key-1".to_owned(),
                modulus: URL_SAFE_NO_PAD.decode(SAML_MODULUS_B64URL).unwrap(),
                exponent: vec![0x01, 0x00, 0x01],
                cert_sha256: Some(wrong_pin),
            }],
        )
        .unwrap();
        let cfg = SamlIdentityProviderConfiguration {
            entity_id: IDP_ISSUER.to_owned(),
            expected_audience: "https://as.example".to_owned(),
            expected_acs_recipient: ACS_RECIPIENT.to_owned(),
            pinned_metadata_digest: sha256_bounded(&md, MAX_SAML_METADATA_BYTES).unwrap(),
            verification_keys: bad_keys,
            require_metadata_cert_pin_match: true,
            tenant: SamlTenantPolicy::SingleTenant,
            tenant_attribute_name: None,
            max_authentication_age: None,
            time_policy: JwtTimePolicy::oidc_default(),
            policy_generation: 7,
            response_policy: EnterpriseResponsePolicy::default(),
        };
        assert_eq!(
            SamlIdentityProviderPolicy::from_metadata_document(cfg, &md, now()).unwrap_err(),
            SamlExchangeError::MetadataKeyPinMismatch
        );
    }

    #[test]
    fn replay_guard_blocks_duplicate_assertion_id_and_enforces_hard_capacity() {
        let md = saml_metadata_xml();
        let policy = saml_policy(&md);
        let prof = enterprise_profile(&["read"]);
        let replay = SamlAssertionReplayGuard::new(1).unwrap();
        let xml = sign_saml_assertion_xml("_saml_replay_1", "alice-corp");

        let _grant = policy
            .admit_assertion_grant(&prof, &xml, Some("_authn_req_1"), &replay, now())
            .expect("first admission must succeed");
        assert_eq!(replay.active_count(), 1);

        // Planted negative: replaying the exact same assertion fails ReplayDetected!
        assert_eq!(
            policy
                .admit_assertion_grant(&prof, &xml, Some("_authn_req_1"), &replay, now())
                .unwrap_err(),
            SamlExchangeError::ReplayDetected
        );

        // Planted negative: a distinct unexpired assertion when capacity=1 fails closed!
        let xml2 = sign_saml_assertion_xml("_saml_replay_2", "bob-corp");
        assert_eq!(
            policy
                .admit_assertion_grant(&prof, &xml2, Some("_authn_req_1"), &replay, now())
                .unwrap_err(),
            SamlExchangeError::ReplayCapacityExhausted
        );
    }

    #[test]
    fn end_to_end_saml_assertion_to_rfc8693_request_to_signed_id_jag_verification() {
        let md = saml_metadata_xml();
        let policy = saml_policy(&md);
        let prof = enterprise_profile(&["read"]);
        let replay = SamlAssertionReplayGuard::new(16).unwrap();
        let xml = sign_saml_assertion_xml("_saml_e2e_1", "alice-corp");
        let secret = EnterpriseClientSecret::try_new("idp-confidential-secret-1").unwrap();

        let grant = policy
            .admit_assertion_grant(&prof, &xml, Some("_authn_req_1"), &replay, now())
            .expect("SAML assertion admission");
        assert_eq!(grant.identity().branch(), EnterpriseAuthBranch::Saml);
        assert_eq!(grant.identity().subject(), "alice-corp");

        // Planted negative: scope expansion beyond profile allowance MUST be rejected!
        let expanded_scopes =
            RequestedEnterpriseScopeSet::from_literals(["read".to_owned(), "write".to_owned()])
                .unwrap();
        let xml_for_scope = sign_saml_assertion_xml("_saml_scope_exp", "alice-corp");
        let grant_for_scope = policy
            .admit_assertion_grant(&prof, &xml_for_scope, Some("_authn_req_1"), &replay, now())
            .unwrap();
        let err = match build_saml_to_id_jag_exchange_request(
            grant_for_scope,
            &prof,
            &secret,
            Some(&expanded_scopes),
            now(),
        ) {
            Err(err) => err,
            Ok(_) => panic!("expected ScopeExpansion refusal"),
        };
        assert_eq!(err, SamlExchangeError::ScopeExpansion);

        // Build real RFC 8693 SAML-to-ID-JAG exchange request.
        let (request, pending) =
            build_saml_to_id_jag_exchange_request(grant, &prof, &secret, None, now())
                .expect("RFC 8693 SAML exchange request");

        let body_str = std::str::from_utf8(request.body()).unwrap();
        assert!(
            body_str
                .contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange")
        );
        assert!(
            body_str
                .contains("requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid-jag")
        );
        assert!(
            body_str
                .contains("subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Asaml2")
        );
        assert!(body_str.contains("audience=https%3A%2F%2Fas.example"));
        assert!(body_str.contains("resource=https%3A%2F%2Fmcp.example%2Fmcp"));
        assert!(body_str.contains("scope=read"));
        // Verify subject_token decodes back to the exact verified SAML XML bytes!
        let encoded_token = body_str
            .split('&')
            .find_map(|pair| pair.strip_prefix("subject_token="))
            .expect("subject_token field");
        assert_eq!(URL_SAFE_NO_PAD.decode(encoded_token).unwrap(), xml);

        // Now mint a real signed ID-JAG token with the SEPARATE ID-JAG keypair and admit it!
        let signed_id_jag = sign_rs256_jwt(
            ID_JAG_PRIVATE_KEY_PKCS8,
            &json!({"alg": "RS256", "typ": "oauth-id-jag+jwt", "kid": "id-jag-key-1"}),
            &json!({
                "iss": IDP_ISSUER,
                "sub": "alice-resource-sub",
                "aud": "https://as.example",
                "client_id": "native-resource",
                "jti": "id-jag-from-saml-1",
                "iat": NOW_SECS - 10,
                "exp": NOW_SECS + 180,
                "resource": "https://mcp.example/mcp",
                "scope": "read"
            }),
        );
        let resp_body = serde_json::to_vec(&json!({
            "access_token": signed_id_jag,
            "issued_token_type": ID_JAG_TOKEN_TYPE,
            "token_type": "N_A",
            "expires_in": 180,
            "scope": "read"
        }))
        .unwrap();
        let resp_headers = vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Cache-Control".to_owned(), "no-store".to_owned()),
            ("Pragma".to_owned(), "no-cache".to_owned()),
        ];
        let id_jag_keys = id_jag_keys_for_profile(&prof);
        let outcome = pending
            .admit_id_jag_response(
                EnterpriseTokenResponse {
                    status: 200,
                    headers: &resp_headers,
                    body: &resp_body,
                },
                &id_jag_keys,
                TenantExpectation::SingleTenant,
                ResourceTenantExpectation::SingleTenant,
                now(),
            )
            .expect("ID-JAG admission after SAML exchange");

        let EnterpriseResponseOutcome::Success {
            value: exchanged, ..
        } = outcome
        else {
            panic!("expected verified SamlExchangedIdJag outcome");
        };
        assert_eq!(
            exchanged.saml_identity().branch(),
            EnterpriseAuthBranch::Saml
        );
        assert_eq!(exchanged.saml_identity().subject(), "alice-corp");
        assert_eq!(exchanged.id_jag().assertion().jti(), "id-jag-from-saml-1");
        assert_eq!(exchanged.id_jag().granted_scopes(), &["read".to_owned()]);
    }

    #[test]
    fn oidc_and_saml_identities_and_branch_readiness_never_conflate() {
        let md = saml_metadata_xml();
        let policy = saml_policy(&md);
        let xml = sign_saml_assertion_xml("_saml_iso_1", "shared-user-id");
        let verified_saml = policy
            .verify_assertion(&xml, Some("_authn_req_1"), now())
            .unwrap();
        let saml_id = NormalizedEnterpriseIdentity::from_saml(&verified_saml);

        // Mint a real signed OIDC ID token with the EXACT SAME issuer and subject string!
        let oidc_jwt = sign_rs256_jwt(
            ID_JAG_PRIVATE_KEY_PKCS8,
            &json!({"alg": "RS256", "typ": "JWT", "kid": "oidc-key-1"}),
            &json!({
                "iss": IDP_ISSUER,
                "sub": "shared-user-id",
                "aud": "native-idp",
                "nonce": "oidc-nonce-1",
                "iat": NOW_SECS - 10,
                "exp": NOW_SECS + 300
            }),
        );
        let oidc_jwks = format!(
            r#"{{"keys":[{{"kty":"RSA","alg":"RS256","use":"sig","kid":"oidc-key-1","n":"{ID_JAG_MODULUS_B64URL}","e":"AQAB"}}]}}"#
        );
        let oidc_keys =
            fastmcp_protocol::jose::enterprise::OidcVerificationKeys::from_trusted_jwks(
                IDP_ISSUER,
                21,
                oidc_jwks.as_bytes(),
            )
            .unwrap();
        let verified_oidc = verify_oidc_id_token(
            &oidc_jwt,
            &oidc_keys,
            &fastmcp_protocol::jose::enterprise::OidcIdTokenExpectations {
                client_id: "native-idp",
                nonce: "oidc-nonce-1",
                access_token: None,
                tenant: TenantExpectation::SingleTenant,
                max_authentication_age: None,
                time: JwtTimePolicy::oidc_default(),
            },
            now(),
        )
        .unwrap();
        let oidc_id = NormalizedEnterpriseIdentity::from_oidc(&verified_oidc);

        // Same issuer & same subject string, DIFFERENT branches -> MUST NEVER equate!
        assert_eq!(saml_id.issuer(), oidc_id.issuer());
        assert_eq!(saml_id.subject(), oidc_id.subject());
        assert_ne!(saml_id, oidc_id);
        assert!(!saml_id.same_principal_and_branch(&oidc_id));
        assert!(saml_id.same_principal_and_branch(&saml_id));
        assert!(oidc_id.same_principal_and_branch(&oidc_id));

        // Independent branch readiness: OIDC-ready never reports SAML-ready and vice versa.
        let oidc_only = EnterpriseBranchReadiness::new(true, "configured", false, "unconfigured");
        assert!(oidc_only.is_branch_ready(EnterpriseAuthBranch::Oidc));
        assert!(!oidc_only.is_branch_ready(EnterpriseAuthBranch::Saml));
        assert!(!oidc_only.both_ready());
        assert!(oidc_only.any_ready());

        let saml_only = EnterpriseBranchReadiness::new(false, "unconfigured", true, "configured");
        assert!(!saml_only.is_branch_ready(EnterpriseAuthBranch::Oidc));
        assert!(saml_only.is_branch_ready(EnterpriseAuthBranch::Saml));
        assert!(!saml_only.both_ready());
        assert!(saml_only.any_ready());
    }

    #[test]
    fn enforces_eager_config_metadata_expiry_skew_replay_tenant_and_large_assertion_bounds() {
        let md = saml_metadata_xml();
        let md_digest = sha256_bounded(&md, MAX_SAML_METADATA_BYTES).unwrap();

        // 1. Eager config refusal for non-HTTPS ACS recipient and empty Exact tenant.
        let bad_acs_cfg = SamlIdentityProviderConfiguration {
            entity_id: IDP_ISSUER.to_owned(),
            expected_audience: "https://as.example".to_owned(),
            expected_acs_recipient: "http://insecure.example/acs".to_owned(),
            pinned_metadata_digest: md_digest,
            verification_keys: saml_keys(),
            require_metadata_cert_pin_match: true,
            tenant: SamlTenantPolicy::SingleTenant,
            tenant_attribute_name: None,
            max_authentication_age: None,
            time_policy: JwtTimePolicy::oidc_default(),
            policy_generation: 7,
            response_policy: EnterpriseResponsePolicy::default(),
        };
        assert_eq!(
            SamlIdentityProviderPolicy::from_metadata_document(bad_acs_cfg, &md, now())
                .unwrap_err(),
            SamlExchangeError::InvalidConfiguration
        );
        let bad_tenant_cfg = SamlIdentityProviderConfiguration {
            entity_id: IDP_ISSUER.to_owned(),
            expected_audience: "https://as.example".to_owned(),
            expected_acs_recipient: ACS_RECIPIENT.to_owned(),
            pinned_metadata_digest: md_digest,
            verification_keys: saml_keys(),
            require_metadata_cert_pin_match: true,
            tenant: SamlTenantPolicy::Exact(String::new()),
            tenant_attribute_name: None,
            max_authentication_age: None,
            time_policy: JwtTimePolicy::oidc_default(),
            policy_generation: 7,
            response_policy: EnterpriseResponsePolicy::default(),
        };
        assert_eq!(
            SamlIdentityProviderPolicy::from_metadata_document(bad_tenant_cfg, &md, now())
                .unwrap_err(),
            SamlExchangeError::InvalidConfiguration
        );

        // 2. Runtime metadata validUntil expiration (metadata validUntil is 2034-01-01T00:00:00Z).
        let policy = saml_policy(&md);
        let prof = enterprise_profile(&["read"]);
        let replay = SamlAssertionReplayGuard::new(16).unwrap();
        let xml = sign_saml_assertion_xml("_saml_md_exp", "alice-corp");
        let after_2034 = UNIX_EPOCH + Duration::from_secs(2_050_000_000);
        assert_eq!(
            policy
                .verify_assertion(&xml, Some("_authn_req_1"), after_2034)
                .unwrap_err(),
            SamlExchangeError::Verification(SamlVerificationError::Expired)
        );
        assert_eq!(
            policy
                .admit_assertion_grant(&prof, &xml, Some("_authn_req_1"), &replay, after_2034)
                .unwrap_err(),
            SamlExchangeError::Verification(SamlVerificationError::Expired)
        );
        assert_eq!(replay.active_count(), 0);

        // 3. Expired-within-clock-skew assertion fails AssertionExpired WITHOUT burning replay slot.
        // NOT_AFTER_ISO is 2033-05-18T03:38:20Z == NOW_SECS + 300; +310s is past NotOnOrAfter
        // yet inside the 60s skew window (with max_authentication_age: None isolating expiry).
        let no_age_policy = SamlIdentityProviderPolicy::from_metadata_document(
            SamlIdentityProviderConfiguration {
                entity_id: IDP_ISSUER.to_owned(),
                expected_audience: "https://as.example".to_owned(),
                expected_acs_recipient: ACS_RECIPIENT.to_owned(),
                pinned_metadata_digest: md_digest,
                verification_keys: saml_keys(),
                require_metadata_cert_pin_match: true,
                tenant: SamlTenantPolicy::SingleTenant,
                tenant_attribute_name: None,
                max_authentication_age: None,
                time_policy: JwtTimePolicy::oidc_default(),
                policy_generation: 7,
                response_policy: EnterpriseResponsePolicy::default(),
            },
            &md,
            now(),
        )
        .unwrap();
        let within_skew_expired = UNIX_EPOCH + Duration::from_secs(NOW_SECS + 310);
        assert_eq!(
            no_age_policy
                .admit_assertion_grant(
                    &prof,
                    &xml,
                    Some("_authn_req_1"),
                    &replay,
                    within_skew_expired,
                )
                .unwrap_err(),
            SamlExchangeError::AssertionExpired
        );
        assert_eq!(
            replay.active_count(),
            0,
            "expired-within-skew assertion must not consume a replay slot"
        );

        // 4. Narrowing non-empty profile scopes to empty MUST fail ScopeExpansion.
        let secret = EnterpriseClientSecret::try_new("idp-confidential-secret-1").unwrap();
        let grant_empty_scope = policy
            .admit_assertion_grant(
                &prof,
                &sign_saml_assertion_xml("_saml_empty_scope", "alice-corp"),
                Some("_authn_req_1"),
                &replay,
                now(),
            )
            .unwrap();
        let empty_scopes =
            RequestedEnterpriseScopeSet::from_literals(Vec::<String>::new()).unwrap();
        assert!(matches!(
            build_saml_to_id_jag_exchange_request(
                grant_empty_scope,
                &prof,
                &secret,
                Some(&empty_scopes),
                now(),
            ),
            Err(SamlExchangeError::ScopeExpansion)
        ));

        // 5. SAML-vs-ID-JAG IdP tenant mismatch MUST fail ProfileMismatch.
        let grant_tenant_check = policy
            .admit_assertion_grant(
                &prof,
                &sign_saml_assertion_xml("_saml_tenant_mismatch", "alice-corp"),
                Some("_authn_req_1"),
                &replay,
                now(),
            )
            .unwrap();
        let (_, pending) =
            build_saml_to_id_jag_exchange_request(grant_tenant_check, &prof, &secret, None, now())
                .unwrap();
        let id_jag_keys = id_jag_keys_for_profile(&prof);
        assert!(matches!(
            pending.admit_id_jag_response(
                EnterpriseTokenResponse {
                    status: 200,
                    headers: &[],
                    body: b"{}",
                },
                &id_jag_keys,
                TenantExpectation::Exact("acme-eu"),
                ResourceTenantExpectation::SingleTenant,
                now(),
            ),
            Err(SamlExchangeError::ProfileMismatch)
        ));

        // 6. Large (>28 KiB XML, ~38 KiB base64url) signed SAML assertion exceeds OIDC's 32 KiB
        // form limit yet succeeds under MAX_SAML_EXCHANGE_FORM_BYTES!
        let large_padding = "A".repeat(28 * 1024);
        let cert_b64 = BASE64_STANDARD.encode(CERT_DER);
        let large_unsigned = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_saml_large_1" IssueInstant="{issue}" Version="2.0">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject>"#,
                r#"<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">alice-large</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData InResponseTo="_authn_req_1" NotOnOrAfter="{not_after}" Recipient="{recipient}"></saml:SubjectConfirmationData>"#,
                r#"</saml:SubjectConfirmation>"#,
                r#"</saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>https://as.example</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}" SessionIndex="saml-sess-large"></saml:AuthnStatement>"#,
                r#"<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>{pad}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#,
                r#"</saml:Assertion>"#
            ),
            issue = ISSUE_ISO,
            issuer = IDP_ISSUER,
            not_after = NOT_AFTER_ISO,
            recipient = ACS_RECIPIENT,
            not_before = NOT_BEFORE_ISO,
            authn = AUTHN_ISO,
            pad = large_padding,
        );
        let digest = sha256_bounded(large_unsigned.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
        let digest_b64 = BASE64_STANDARD.encode(digest.as_bytes());
        let signed_info = format!(
            concat!(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>"#,
                r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>"#,
                r##"<ds:Reference URI="#_saml_large_1">"##,
                r#"<ds:Transforms>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>"#,
                r#"<ds:DigestValue>{digest_b64}</ds:DigestValue>"#,
                r#"</ds:Reference></ds:SignedInfo>"#
            ),
            digest_b64 = digest_b64,
        );
        let kp = RsaKeyPair::from_pkcs8(&BASE64_STANDARD.decode(SAML_PRIVATE_KEY_PKCS8).unwrap())
            .unwrap();
        let mut sig = vec![0u8; kp.public().modulus_len()];
        kp.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signed_info.as_bytes(),
            &mut sig,
        )
        .unwrap();
        let sig_b64 = BASE64_STANDARD.encode(&sig);
        let sig_block = format!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:KeyName>saml-key-1</ds:KeyName><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"#
        );
        let large_xml =
            large_unsigned.replacen("</saml:Issuer>", &format!("</saml:Issuer>{sig_block}"), 1);
        assert!(large_xml.len() > 28 * 1024);
        let large_grant = policy
            .admit_assertion_grant(
                &prof,
                large_xml.as_bytes(),
                Some("_authn_req_1"),
                &replay,
                now(),
            )
            .expect("large SAML assertion must admit");
        let (large_req, _) =
            build_saml_to_id_jag_exchange_request(large_grant, &prof, &secret, None, now())
                .expect("large SAML assertion must encode within MAX_SAML_EXCHANGE_FORM_BYTES");
        assert!(large_req.body().len() > 36 * 1024);
    }

    #[test]
    fn guarded_https_driver_exchanges_saml_grant_for_id_jag_and_enforces_transport_and_key_gates() {
        use crate::http_auth::enterprise::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response, run_exchange_async,
        };
        use asupersync::Cx;

        let md = saml_metadata_xml();
        let policy = saml_policy(&md);
        let prof = enterprise_profile(&["read"]);
        let replay = SamlAssertionReplayGuard::new(16).unwrap();
        let secret = EnterpriseClientSecret::try_new("idp-driver-secret-1").unwrap();
        let id_jag_keys = id_jag_keys_for_profile(&prof);

        let signed_id_jag = sign_rs256_jwt(
            ID_JAG_PRIVATE_KEY_PKCS8,
            &json!({"alg": "RS256", "typ": "oauth-id-jag+jwt", "kid": "id-jag-key-1"}),
            &json!({
                "iss": IDP_ISSUER,
                "sub": "alice-resource-sub",
                "aud": "https://as.example",
                "client_id": "native-resource",
                "jti": "id-jag-driver-saml-1",
                "iat": NOW_SECS - 10,
                "exp": NOW_SECS + 180,
                "resource": "https://mcp.example/mcp",
                "scope": "read"
            }),
        );
        let ok_body = serde_json::to_vec(&json!({
            "access_token": signed_id_jag,
            "issued_token_type": ID_JAG_TOKEN_TYPE,
            "token_type": "N_A",
            "expires_in": 180,
            "scope": "read"
        }))
        .unwrap();

        // 1. Positive guarded HTTPS SAML-to-ID-JAG exchange over EnterpriseExchangeDriver.
        run_exchange_async(async {
            let cx = Cx::current().expect("runtime Cx");
            let poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                ok_body.clone(),
            ))]);
            let (driver, _) = driver_with_poster(prof.clone(), std::sync::Arc::clone(&poster));
            let xml = sign_saml_assertion_xml("_saml_driver_ok", "alice-corp");
            let grant = policy
                .admit_assertion_grant(&prof, &xml, Some("_authn_req_1"), &replay, now())
                .unwrap();

            let (outcome, observation) = driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant,
                    &secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .expect("guarded HTTPS SAML exchange must succeed");
            assert_eq!(observation.endpoint(), "https://idp.example/token");
            assert_eq!(observation.provenance().host, "idp.example");
            let EnterpriseResponseOutcome::Success {
                value: exchanged, ..
            } = outcome
            else {
                panic!("expected Success outcome");
            };
            assert_eq!(
                exchanged.saml_identity().branch(),
                EnterpriseAuthBranch::Saml
            );
            assert_eq!(exchanged.saml_identity().subject(), "alice-corp");
            assert_eq!(exchanged.id_jag().assertion().jti(), "id-jag-driver-saml-1");
            let recorded = poster.take_recorded();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].host, "idp.example");
            assert!(recorded[0].has_authorization);
            assert!(
                recorded[0].body.contains(
                    "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Asaml2"
                )
            );

            // 2. Planted negative: tenant mismatch fails closed BEFORE any network dispatch.
            let empty_poster = ScriptedExchangePoster::new(vec![]);
            let (mismatch_driver, _) =
                driver_with_poster(prof.clone(), std::sync::Arc::clone(&empty_poster));
            let xml_tm = sign_saml_assertion_xml("_saml_driver_tm", "alice-corp");
            let grant_tm = policy
                .admit_assertion_grant(&prof, &xml_tm, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let err = mismatch_driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant_tm,
                    &secret,
                    &id_jag_keys,
                    TenantExpectation::Exact("acme-eu"),
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .err()
                .expect("tenant mismatch must fail");
            assert_eq!(
                err,
                EnterpriseExchangeError::ResponseRejected(
                    EnterpriseResponseError::PolicyBindingMismatch
                )
            );
            assert!(
                empty_poster.take_recorded().is_empty(),
                "policy mismatch must refuse before any HTTP dispatch"
            );

            // 3. Planted negative: HTTP redirect from IdP fails RedirectRefused.
            let mut redir_resp =
                ok_exchange_response("idp.example", "test-root-rev-1", ok_body.clone());
            redir_resp.status = 302;
            redir_resp.redirect = Some(fastmcp_transport::GuardedHttpRedirect {
                status: 302,
                location: Some("https://evil.example/token".to_owned()),
            });
            let redir_poster = ScriptedExchangePoster::new(vec![Ok(redir_resp)]);
            let (redir_driver, _) = driver_with_poster(prof.clone(), redir_poster);
            let xml_redir = sign_saml_assertion_xml("_saml_driver_redir", "alice-corp");
            let grant_redir = policy
                .admit_assertion_grant(&prof, &xml_redir, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let err = redir_driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant_redir,
                    &secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .err()
                .expect("redirect must be refused");
            assert_eq!(err, EnterpriseExchangeError::RedirectRefused);

            // 4. Planted negative: wrong TLS peer host fails EvidenceMismatch.
            let wrong_host_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "evil.example",
                "test-root-rev-1",
                ok_body.clone(),
            ))]);
            let (host_driver, _) = driver_with_poster(prof.clone(), wrong_host_poster);
            let xml_host = sign_saml_assertion_xml("_saml_driver_host", "alice-corp");
            let grant_host = policy
                .admit_assertion_grant(&prof, &xml_host, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let err = host_driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant_host,
                    &secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .err()
                .expect("wrong TLS peer host must fail");
            assert_eq!(err, EnterpriseExchangeError::EvidenceMismatch);

            // 5. Planted negative: ID-JAG signed with the SAML key (wrong key authority!) fails.
            let cross_signed_id_jag = sign_rs256_jwt(
                SAML_PRIVATE_KEY_PKCS8,
                &json!({"alg": "RS256", "typ": "oauth-id-jag+jwt", "kid": "id-jag-key-1"}),
                &json!({
                    "iss": IDP_ISSUER,
                    "sub": "alice-resource-sub",
                    "aud": "https://as.example",
                    "client_id": "native-resource",
                    "jti": "id-jag-wrong-key",
                    "iat": NOW_SECS - 10,
                    "exp": NOW_SECS + 180,
                    "resource": "https://mcp.example/mcp",
                    "scope": "read"
                }),
            );
            let bad_sig_body = serde_json::to_vec(&json!({
                "access_token": cross_signed_id_jag,
                "issued_token_type": ID_JAG_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 180,
                "scope": "read"
            }))
            .unwrap();
            let bad_sig_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                bad_sig_body,
            ))]);
            let (bad_sig_driver, _) = driver_with_poster(prof.clone(), bad_sig_poster);
            let xml_badsig = sign_saml_assertion_xml("_saml_driver_badsig", "alice-corp");
            let grant_badsig = policy
                .admit_assertion_grant(&prof, &xml_badsig, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let err = bad_sig_driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant_badsig,
                    &secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .err()
                .expect("ID-JAG signed by SAML key must fail verification");
            assert_eq!(
                err,
                EnterpriseExchangeError::ResponseRejected(
                    EnterpriseResponseError::AssertionRejected
                )
            );

            // 6. Positive + planted negative for exchange_saml_grant_for_id_jag_with_provider:
            //    protected IdP credential provider succeeds, while ResourceAS-role provider fails
            //    closed before any HTTP dispatch!
            use crate::http_auth::enterprise::credentials::EnterpriseCredentialRole;
            use crate::http_auth::enterprise::credentials::tests::CredentialStoreFixture;
            use crate::http_auth::enterprise::response::tests::{
                protected_exchange_provider, subject_mappings,
            };

            let mappings = subject_mappings(&prof);
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &prof,
                mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "protected-saml-idp-secret-1",
            )
            .await;
            let (resource_as_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &prof,
                mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "protected-resource-secret-1",
            )
            .await;

            let prov_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                ok_body.clone(),
            ))]);
            let (prov_driver, _) =
                driver_with_poster(prof.clone(), std::sync::Arc::clone(&prov_poster));
            let xml_prov = sign_saml_assertion_xml("_saml_driver_prov_ok", "alice-corp");
            let grant_prov = policy
                .admit_assertion_grant(&prof, &xml_prov, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let (prov_outcome, prov_obs) = prov_driver
                .exchange_saml_grant_for_id_jag_with_provider(
                    &cx,
                    grant_prov,
                    &idp_provider,
                    mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .expect("protected IdP credential provider SAML exchange must succeed");
            assert_eq!(prov_obs.endpoint(), "https://idp.example/token");
            assert!(matches!(
                prov_outcome,
                EnterpriseResponseOutcome::Success { .. }
            ));
            assert_eq!(prov_poster.take_recorded().len(), 1);

            // Planted negative: ResourceAS-role provider cannot be used for IdP SAML exchange!
            let wrong_role_poster = ScriptedExchangePoster::new(vec![]);
            let (wrong_role_driver, _) =
                driver_with_poster(prof.clone(), std::sync::Arc::clone(&wrong_role_poster));
            let xml_role = sign_saml_assertion_xml("_saml_driver_wrong_role", "alice-corp");
            let grant_role = policy
                .admit_assertion_grant(&prof, &xml_role, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let role_err = wrong_role_driver
                .exchange_saml_grant_for_id_jag_with_provider(
                    &cx,
                    grant_role,
                    &resource_as_provider,
                    mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .err()
                .expect("wrong credential role provider must fail closed");
            assert!(matches!(
                role_err,
                EnterpriseExchangeError::CredentialRejected(_)
            ));
            assert!(
                wrong_role_poster.take_recorded().is_empty(),
                "wrong credential role must refuse before any HTTP dispatch"
            );
        });
    }
}
