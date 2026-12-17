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
//!   guarded HTTPS transport, and feed into the signed ID-JAG admission
//!   boundary (`EnterpriseIdJagResponse` → `SamlExchangedIdJag`).
//! - `SamlSubjectMappingTable`, `PreexistingSamlSubjectMapping`,
//!   `SamlSubjectBinding`, `SamlBoundAccessToken`, and
//!   `EnterpriseExchangeDriver::exchange_saml_id_jag_for_access_token` /
//!   `exchange_saml_id_jag_for_access_token_with_provider` complete Stage 2:
//!   resolving the verified SAML identity against a reviewed, branch-isolated
//!   pre-existing mapping table (refusing OIDC identities and unmapped
//!   subjects fail-closed before credential or network access), posting the
//!   RFC 7523 `jwt-bearer` grant to the Resource AS over guarded HTTPS, and
//!   producing a resource-bound `SamlBoundAccessToken` convertible into a
//!   live `BoundBearerCredential`.
//! - `IdentityAssertionReplay::reserve_saml` additionally consumes the assertion
//!   through the external durable alias/fence/receipt contract.
//!   `exchange_reserved_saml_grant_for_id_jag` and
//!   `exchange_reserved_saml_id_jag_for_access_token` retain that owner through
//!   both POSTs and require an `EnterpriseSamlSubjectMappingTable` before
//!   creating a resource-bound bearer credential. Original expiry and tenant
//!   extraction provenance survive independently of subsequent configuration.
//!
//! No-claim boundary: this module provides bounded local SAML verification,
//! metadata pinning, local and external-store replay integration, and the two
//! guarded token exchanges. Browser SSO launch, sealed ACS acquisition,
//! external replay-provider durability, and live external IdP qualification
//! remain separate deployment responsibilities. The reserved entry points
//! retain durable replay guards without manufacturing native acquisition proof.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::security::SecretString;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fastmcp_core::{
    CanonicalHttpUrl, McpRequestCancellation, Sha256Digest, crypto::sha256_bounded,
};
use fastmcp_protocol::jose::enterprise::{
    IdJagVerificationKeys, JwtTimePolicy, ResourceTenantExpectation, TenantExpectation,
    VerifiedIdJag, VerifiedOidcIdToken,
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

use super::identity::{
    EnterpriseIdentityError, EnterpriseIdentitySnapshotKey,
    MAX_ENTERPRISE_IDENTITY_REVIEW_LIFETIME, MAX_ENTERPRISE_SUBJECT_MAPPINGS,
};
use super::policy::{
    EnterpriseProfile, ID_JAG_TOKEN_TYPE, RequestedEnterpriseScopeSet, TOKEN_EXCHANGE_GRANT,
};
use super::response::{
    EnterpriseAccessTokenResponse, EnterpriseClientSecret, EnterpriseExchangeError,
    EnterpriseIdJagResponse, EnterpriseResponseError, EnterpriseResponseOutcome,
    EnterpriseResponsePolicy, EnterpriseTokenResponse, build_confidential_token_request_with_limit,
};
use crate::http_auth::BoundBearerCredential;

/// RFC 8693 §3 token type identifier for SAML 2.0 assertions.
pub const SAML2_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:saml2";
/// RFC 8693 §3 token type identifier for OAuth 2.0 refresh tokens (`COMPREHENSIVE_PLAN` §0.6).
pub const REFRESH_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:refresh_token";
/// Maximum entries retained by one in-process `SamlAssertionReplayGuard`.
pub const MAX_SAML_REPLAY_ENTRIES: usize = 16_384;
/// Maximum encoded size of an opaque SAML-exchanged refresh token held in memory.
pub const MAX_SAML_REFRESH_TOKEN_BYTES: usize = 4_096;
/// Default maximum number of refresh-token rotations permitted for one SAML custody chain.
pub const DEFAULT_MAX_SAML_REFRESH_ROTATIONS: u32 = 16;
/// Hard ceiling on permitted refresh-token rotations for one SAML custody chain.
pub const MAX_SAML_REFRESH_ROTATIONS: u32 = 64;
/// Hard ceiling on lifetime of a SAML-exchanged refresh token held in bounded custody (7 days).
pub const MAX_SAML_REFRESH_TOKEN_LIFETIME: Duration = Duration::from_hours(168);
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
    /// SAML refresh-token custody was explicitly revoked before or during exchange.
    RefreshTokenRevoked,
    /// SAML refresh-token rotation budget reached its configured ceiling.
    RefreshTokenRotationExhausted,
    /// IdP returned an unchanged or previously consumed refresh token instead of rotating.
    RefreshTokenReuseDetected,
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
            Self::RefreshTokenRevoked => {
                formatter.write_str("SAML refresh-token custody has been revoked")
            }
            Self::RefreshTokenRotationExhausted => {
                formatter.write_str("SAML refresh-token rotation ceiling reached")
            }
            Self::RefreshTokenReuseDetected => {
                formatter.write_str("SAML refresh-token replay or non-rotation detected")
            }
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
    pub const fn verification_key_generation(&self) -> u64 {
        self.config.verification_keys.generation()
    }

    #[must_use]
    pub const fn max_authentication_age(&self) -> Option<Duration> {
        self.config.max_authentication_age
    }

    /// Effective signed Attribute name used to select the tenant namespace.
    #[must_use]
    pub fn tenant_attribute_name(&self) -> &str {
        self.config
            .tenant_attribute_name
            .as_deref()
            .unwrap_or("tenant")
    }

    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        match &self.config.tenant {
            SamlTenantPolicy::SingleTenant => None,
            SamlTenantPolicy::Exact(tenant) => Some(tenant),
        }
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

        let mut effective_expires_at = self
            .metadata
            .valid_until()
            .map_or(assertion.not_on_or_after(), |expiry| {
                expiry.min(assertion.not_on_or_after())
            });
        if let Some(maximum_age) = self.config.max_authentication_age {
            let expiry = assertion.authn_instant().checked_add(maximum_age).ok_or(
                SamlExchangeError::Verification(SamlVerificationError::InvalidTime),
            )?;
            effective_expires_at = effective_expires_at.min(expiry);
        }
        if effective_expires_at <= now {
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
            metadata_digest: self.metadata.metadata_digest(),
            metadata_valid_until: self.metadata.valid_until(),
            effective_expires_at,
            tenant_attribute_name: self.tenant_attribute_name().to_owned(),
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
    metadata_digest: Sha256Digest,
    metadata_valid_until: Option<SystemTime>,
    effective_expires_at: SystemTime,
    tenant_attribute_name: String,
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

    /// Exact pinned metadata from the policy that verified this assertion.
    #[must_use]
    pub const fn metadata_digest(&self) -> Sha256Digest {
        self.metadata_digest
    }

    /// Earliest original signed, metadata, and authentication-age expiry.
    /// Subsequent configuration cannot extend the assertion's admitted lifetime.
    #[must_use]
    pub const fn effective_expires_at(&self) -> SystemTime {
        self.effective_expires_at
    }

    #[must_use]
    pub fn tenant_attribute_name(&self) -> &str {
        &self.tenant_attribute_name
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
    saml_assertion: VerifiedSamlAssertion,
    saml_metadata_digest: Sha256Digest,
    metadata_valid_until: Option<SystemTime>,
    saml_effective_expires_at: SystemTime,
    saml_tenant_attribute_name: String,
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
        if self
            .metadata_valid_until
            .is_some_and(|exp| received_at >= exp)
        {
            return Err(SamlExchangeError::Verification(
                SamlVerificationError::Expired,
            ));
        }
        if received_at >= self.saml_effective_expires_at {
            return Err(SamlExchangeError::AssertionExpired);
        }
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
                        saml_assertion: self.saml_assertion,
                        saml_metadata_digest: self.saml_metadata_digest,
                        metadata_valid_until: self.metadata_valid_until,
                        saml_effective_expires_at: self.saml_effective_expires_at,
                        saml_tenant_attribute_name: self.saml_tenant_attribute_name,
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
/// Consumed directly by Stage 2
/// (`EnterpriseExchangeDriver::exchange_saml_id_jag_for_access_token` /
/// `exchange_saml_id_jag_for_access_token_with_provider`) together with an
/// operator-reviewed [`SamlSubjectMappingTable`], preserving explicit
/// `EnterpriseAuthBranch::Saml` identity tagging through final resource access.
pub struct SamlExchangedIdJag {
    id_jag: EnterpriseIdJagResponse,
    saml_identity: NormalizedEnterpriseIdentity,
    saml_policy_generation: u64,
    saml_assertion: VerifiedSamlAssertion,
    saml_metadata_digest: Sha256Digest,
    metadata_valid_until: Option<SystemTime>,
    saml_effective_expires_at: SystemTime,
    saml_tenant_attribute_name: String,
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

    /// Full verified SAML facts, including the exact NameID format, audience,
    /// recipient, signed conditions, and independent SAML key authority.
    #[must_use]
    pub const fn saml_assertion(&self) -> &VerifiedSamlAssertion {
        &self.saml_assertion
    }

    #[must_use]
    pub const fn saml_metadata_digest(&self) -> Sha256Digest {
        self.saml_metadata_digest
    }

    #[must_use]
    pub const fn saml_effective_expires_at(&self) -> SystemTime {
        self.saml_effective_expires_at
    }

    #[must_use]
    pub fn saml_tenant_attribute_name(&self) -> &str {
        &self.saml_tenant_attribute_name
    }

    #[must_use]
    pub const fn metadata_valid_until(&self) -> Option<SystemTime> {
        self.metadata_valid_until
    }

    /// Consumes this wrapper and returns the underlying `EnterpriseIdJagResponse`
    /// together with its SAML `NormalizedEnterpriseIdentity` provenance.
    #[must_use]
    pub fn into_parts(self) -> (EnterpriseIdJagResponse, NormalizedEnterpriseIdentity) {
        (self.id_jag, self.saml_identity)
    }

    pub(super) fn into_driver_parts(
        self,
    ) -> (
        EnterpriseIdJagResponse,
        NormalizedEnterpriseIdentity,
        u64,
        Option<SystemTime>,
    ) {
        (
            self.id_jag,
            self.saml_identity,
            self.saml_policy_generation,
            self.metadata_valid_until,
        )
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
    if now >= grant.effective_expires_at {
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
        saml_assertion: grant.assertion,
        saml_metadata_digest: grant.metadata_digest,
        metadata_valid_until: grant.metadata_valid_until,
        saml_effective_expires_at: grant.effective_expires_at,
        saml_tenant_attribute_name: grant.tenant_attribute_name,
    };
    Ok((request, pending))
}

fn validate_opaque_refresh_token(token: &SecretString) -> Result<Sha256Digest, SamlExchangeError> {
    let raw = token.as_str();
    if raw.is_empty()
        || raw.len() > MAX_SAML_REFRESH_TOKEN_BYTES
        || raw.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(SamlExchangeError::ResponseRejected(
            EnterpriseResponseError::InvalidResponse,
        ));
    }
    sha256_bounded(raw.as_bytes(), MAX_SAML_REFRESH_TOKEN_BYTES)
        .map_err(|_| SamlExchangeError::ResponseRejected(EnterpriseResponseError::InvalidResponse))
}

/// Cloneable revocation handle shared across an entire SAML refresh-token
/// rotation family (`COMPREHENSIVE_PLAN` §0.6).
///
/// Revoking this handle immediately invalidates the active
/// [`SamlRefreshTokenCustody`] and every rotated descendant in the same family,
/// refusing dispatch and response admission fail-closed.
#[derive(Clone)]
pub struct SamlRefreshTokenRevocationHandle {
    revoked: Arc<AtomicBool>,
    external_revocation: McpRequestCancellation,
}

impl fmt::Debug for SamlRefreshTokenRevocationHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlRefreshTokenRevocationHandle")
            .field("revoked", &self.is_revoked())
            .finish_non_exhaustive()
    }
}

impl SamlRefreshTokenRevocationHandle {
    /// Irreversibly revokes this SAML refresh-token family and wakes any
    /// in-flight Stage 1b or Stage 2 exchange bound to this family.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
        let _ = self.external_revocation.cancel();
    }

    /// Returns whether this refresh-token family has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    pub(super) fn is_externally_revoked(&self) -> bool {
        self.external_revocation.is_cancel_requested()
    }

    pub(super) async fn externally_revoked(&self) {
        self.external_revocation.cancelled().await;
    }
}

/// Bounded, zeroizing, non-cloneable custody owner for a SAML-exchanged
/// RFC 8693 refresh token (`COMPREHENSIVE_PLAN` §0.6).
///
/// Consuming this owner in [`build_saml_refresh_token_to_id_jag_request`] (or
/// [`super::response::EnterpriseExchangeDriver::exchange_saml_refresh_token_for_id_jag_with_provider`])
/// enforces single-use consumption, rotation-cap bounds, family-wide replay /
/// non-rotation detection, revocation propagation, metadata expiry clamping,
/// and strict SAML branch provenance preservation.
///
/// Never exposes raw refresh-token bytes in `Debug`, `Display`, or getters,
/// and zeroizes the token buffer on drop.
pub struct SamlRefreshTokenCustody {
    token: SecretString,
    token_digest: Sha256Digest,
    consumed_digests: BTreeSet<[u8; 32]>,
    generation: u64,
    max_rotations: u32,
    revoked: Arc<AtomicBool>,
    external_revocation: McpRequestCancellation,
    profile: EnterpriseProfile,
    response_policy: EnterpriseResponsePolicy,
    granted_scopes: RequestedEnterpriseScopeSet,
    saml_identity: NormalizedEnterpriseIdentity,
    saml_policy_generation: u64,
    saml_assertion: VerifiedSamlAssertion,
    saml_metadata_digest: Sha256Digest,
    metadata_valid_until: Option<SystemTime>,
    saml_effective_expires_at: SystemTime,
    saml_tenant_attribute_name: String,
    expires_at: SystemTime,
}

impl SamlRefreshTokenCustody {
    /// Returns a cloneable revocation handle bound to this refresh-token family.
    #[must_use]
    pub fn revocation_handle(&self) -> SamlRefreshTokenRevocationHandle {
        SamlRefreshTokenRevocationHandle {
            revoked: Arc::clone(&self.revoked),
            external_revocation: self.external_revocation.clone(),
        }
    }

    /// Irreversibly revokes this refresh-token family and wakes any in-flight
    /// Stage 1b or Stage 2 exchange bound to this family.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
        let _ = self.external_revocation.cancel();
    }

    /// Returns whether this refresh-token family has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    /// Current rotation generation (1 for the initial SAML-exchanged token).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Maximum permitted rotations configured for this custody chain.
    #[must_use]
    pub const fn max_rotations(&self) -> u32 {
        self.max_rotations
    }

    /// Remaining rotations allowed before custody refuses further rotation.
    #[must_use]
    pub fn remaining_rotations(&self) -> u32 {
        let used = u32::try_from(self.generation.saturating_sub(1)).unwrap_or(u32::MAX);
        self.max_rotations.saturating_sub(used)
    }

    /// Effective expiry clamped to response lifetime, custody ceiling,
    /// original SAML assertion expiry, and IdP metadata expiry.
    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    #[must_use]
    pub const fn profile(&self) -> &EnterpriseProfile {
        &self.profile
    }

    #[must_use]
    pub const fn response_policy(&self) -> EnterpriseResponsePolicy {
        self.response_policy
    }

    #[must_use]
    pub const fn saml_identity(&self) -> &NormalizedEnterpriseIdentity {
        &self.saml_identity
    }

    #[must_use]
    pub fn granted_scopes(&self) -> &[String] {
        self.granted_scopes.as_slice()
    }

    #[must_use]
    pub const fn metadata_valid_until(&self) -> Option<SystemTime> {
        self.metadata_valid_until
    }

    #[must_use]
    pub const fn token_digest(&self) -> Sha256Digest {
        self.token_digest
    }
}

impl fmt::Debug for SamlRefreshTokenCustody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlRefreshTokenCustody")
            .field("generation", &self.generation)
            .field("max_rotations", &self.max_rotations)
            .field("revoked", &self.is_revoked())
            .field("saml_identity", &self.saml_identity)
            .field("granted_scopes", &self.granted_scopes.as_slice())
            .finish_non_exhaustive()
    }
}

/// Pending Stage 1a RFC 8693 SAML-to-refresh-token exchange awaiting bounded
/// IdP response admission (`COMPREHENSIVE_PLAN` §0.6).
pub struct PendingSamlRefreshTokenExchange {
    profile: EnterpriseProfile,
    response_policy: EnterpriseResponsePolicy,
    requested_scopes: RequestedEnterpriseScopeSet,
    saml_identity: NormalizedEnterpriseIdentity,
    saml_policy_generation: u64,
    saml_assertion: VerifiedSamlAssertion,
    saml_metadata_digest: Sha256Digest,
    metadata_valid_until: Option<SystemTime>,
    saml_effective_expires_at: SystemTime,
    saml_tenant_attribute_name: String,
}

impl PendingSamlRefreshTokenExchange {
    #[must_use]
    pub const fn requested_scopes(&self) -> &RequestedEnterpriseScopeSet {
        &self.requested_scopes
    }

    /// Consumes this pending exchange, validates the RFC 8693 refresh-token
    /// response (`issued_token_type=urn:ietf:params:oauth:token-type:refresh_token`,
    /// `token_type=N_A`, bounded positive `expires_in`, scope subset), and
    /// places the token under zeroizing [`SamlRefreshTokenCustody`].
    pub fn admit_refresh_token_response(
        self,
        response: EnterpriseTokenResponse<'_>,
        max_lifetime: Duration,
        max_rotations: u32,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<SamlRefreshTokenCustody>, SamlExchangeError> {
        if max_lifetime < Duration::from_secs(1)
            || max_lifetime > MAX_SAML_REFRESH_TOKEN_LIFETIME
            || max_rotations > MAX_SAML_REFRESH_ROTATIONS
        {
            return Err(SamlExchangeError::InvalidConfiguration);
        }
        if self
            .metadata_valid_until
            .is_some_and(|exp| received_at >= exp)
        {
            return Err(SamlExchangeError::Verification(
                SamlVerificationError::Expired,
            ));
        }
        if received_at >= self.saml_effective_expires_at {
            return Err(SamlExchangeError::AssertionExpired);
        }
        let outcome = self
            .profile
            .admit_saml_refresh_token_wire(
                response,
                &self.requested_scopes,
                self.response_policy,
                max_lifetime,
                received_at,
            )
            .map_err(SamlExchangeError::ResponseRejected)?;
        match outcome {
            EnterpriseResponseOutcome::Success {
                value: (token, granted_scopes, mut expires_at),
                cache,
            } => {
                let token_digest = validate_opaque_refresh_token(&token)?;
                expires_at = expires_at.min(self.saml_effective_expires_at);
                if let Some(md_exp) = self.metadata_valid_until {
                    expires_at = expires_at.min(md_exp);
                }
                if expires_at <= received_at {
                    return Err(SamlExchangeError::AssertionExpired);
                }
                let mut consumed_digests = BTreeSet::new();
                consumed_digests.insert(token_digest.into_bytes());
                Ok(EnterpriseResponseOutcome::Success {
                    value: SamlRefreshTokenCustody {
                        token,
                        token_digest,
                        consumed_digests,
                        generation: 1,
                        max_rotations,
                        revoked: Arc::new(AtomicBool::new(false)),
                        external_revocation: McpRequestCancellation::new(),
                        profile: self.profile,
                        response_policy: self.response_policy,
                        granted_scopes,
                        saml_identity: self.saml_identity,
                        saml_policy_generation: self.saml_policy_generation,
                        saml_assertion: self.saml_assertion,
                        saml_metadata_digest: self.saml_metadata_digest,
                        metadata_valid_until: self.metadata_valid_until,
                        saml_effective_expires_at: self.saml_effective_expires_at,
                        saml_tenant_attribute_name: self.saml_tenant_attribute_name,
                        expires_at,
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

/// Consumes a one-shot [`VerifiedSamlAssertionGrant`] and builds the Stage 1a
/// confidential RFC 8693 SAML-to-refresh-token `GuardedHttpRequest`
/// (`subject_token_type=urn:ietf:params:oauth:token-type:saml2`,
/// `requested_token_type=urn:ietf:params:oauth:token-type:refresh_token`).
pub fn build_saml_to_refresh_token_exchange_request(
    grant: VerifiedSamlAssertionGrant,
    profile: &EnterpriseProfile,
    client_secret: &EnterpriseClientSecret,
    requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
    now: SystemTime,
) -> Result<(GuardedHttpRequest, PendingSamlRefreshTokenExchange), SamlExchangeError> {
    build_saml_to_refresh_token_exchange_request_with_secret(
        grant,
        profile,
        client_secret.as_str(),
        requested_scopes_override,
        now,
    )
}

pub(super) fn build_saml_to_refresh_token_exchange_request_with_secret(
    grant: VerifiedSamlAssertionGrant,
    profile: &EnterpriseProfile,
    client_secret: &str,
    requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
    now: SystemTime,
) -> Result<(GuardedHttpRequest, PendingSamlRefreshTokenExchange), SamlExchangeError> {
    if grant.profile != *profile {
        return Err(SamlExchangeError::ProfileMismatch);
    }
    if grant.metadata_valid_until.is_some_and(|exp| now >= exp) {
        return Err(SamlExchangeError::Verification(
            SamlVerificationError::Expired,
        ));
    }
    if now >= grant.effective_expires_at {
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
        ("requested_token_type", REFRESH_TOKEN_TYPE),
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

    let pending = PendingSamlRefreshTokenExchange {
        profile: grant.profile,
        response_policy: grant.response_policy,
        requested_scopes: effective_scopes,
        saml_identity: grant.identity,
        saml_policy_generation: grant.policy_generation,
        saml_assertion: grant.assertion,
        saml_metadata_digest: grant.metadata_digest,
        metadata_valid_until: grant.metadata_valid_until,
        saml_effective_expires_at: grant.effective_expires_at,
        saml_tenant_attribute_name: grant.tenant_attribute_name,
    };
    Ok((request, pending))
}

/// Output of Stage 1b (`refresh_token -> ID-JAG`): the signed
/// [`SamlExchangedIdJag`] paired with an optional rotated
/// [`SamlRefreshTokenCustody`] belonging to the same revocation family.
pub struct SamlRefreshedIdJag {
    id_jag: SamlExchangedIdJag,
    rotated_refresh_token: Option<SamlRefreshTokenCustody>,
}

impl SamlRefreshedIdJag {
    #[must_use]
    pub const fn id_jag(&self) -> &SamlExchangedIdJag {
        &self.id_jag
    }

    #[must_use]
    pub const fn rotated_refresh_token(&self) -> Option<&SamlRefreshTokenCustody> {
        self.rotated_refresh_token.as_ref()
    }

    /// Splits the Stage 1b result into the Stage-2 ID-JAG owner and any
    /// rotated refresh-token custody owner.
    #[must_use]
    pub fn into_parts(self) -> (SamlExchangedIdJag, Option<SamlRefreshTokenCustody>) {
        (self.id_jag, self.rotated_refresh_token)
    }
}

/// Pending Stage 1b RFC 8693 refresh-token-to-ID-JAG exchange awaiting signed
/// ID-JAG admission and optional refresh-token rotation checks.
pub struct PendingSamlRefreshIdJagExchange {
    consumed_digests: BTreeSet<[u8; 32]>,
    generation: u64,
    max_rotations: u32,
    revoked: Arc<AtomicBool>,
    external_revocation: McpRequestCancellation,
    profile: EnterpriseProfile,
    response_policy: EnterpriseResponsePolicy,
    granted_refresh_scopes: RequestedEnterpriseScopeSet,
    requested_scopes: RequestedEnterpriseScopeSet,
    saml_identity: NormalizedEnterpriseIdentity,
    saml_policy_generation: u64,
    saml_assertion: VerifiedSamlAssertion,
    saml_metadata_digest: Sha256Digest,
    metadata_valid_until: Option<SystemTime>,
    saml_effective_expires_at: SystemTime,
    saml_tenant_attribute_name: String,
    refresh_expires_at: SystemTime,
}

impl PendingSamlRefreshIdJagExchange {
    #[must_use]
    pub const fn requested_scopes(&self) -> &RequestedEnterpriseScopeSet {
        &self.requested_scopes
    }

    /// Admits the signed ID-JAG response and validates any rotated
    /// `refresh_token` against the rotation ceiling, family-wide reuse set,
    /// revocation flag, and metadata/custody expiry bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_id_jag_response(
        mut self,
        response: EnterpriseTokenResponse<'_>,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        max_rotated_refresh_lifetime: Duration,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<SamlRefreshedIdJag>, SamlExchangeError> {
        if max_rotated_refresh_lifetime < Duration::from_secs(1)
            || max_rotated_refresh_lifetime > MAX_SAML_REFRESH_TOKEN_LIFETIME
        {
            return Err(SamlExchangeError::InvalidConfiguration);
        }
        if self.revoked.load(Ordering::SeqCst) {
            return Err(SamlExchangeError::RefreshTokenRevoked);
        }
        if self
            .metadata_valid_until
            .is_some_and(|exp| received_at >= exp)
        {
            return Err(SamlExchangeError::Verification(
                SamlVerificationError::Expired,
            ));
        }
        if received_at >= self.refresh_expires_at || received_at >= self.saml_effective_expires_at {
            return Err(SamlExchangeError::AssertionExpired);
        }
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
            .admit_id_jag_response_with_optional_refresh(
                response,
                &self.requested_scopes,
                id_jag_keys,
                idp_tenant,
                resource_tenant,
                self.response_policy,
                received_at,
            )
            .map_err(SamlExchangeError::ResponseRejected)?;
        match outcome {
            EnterpriseResponseOutcome::Success {
                value: (id_jag, rotated_token),
                cache,
            } => {
                if self.revoked.load(Ordering::SeqCst) {
                    return Err(SamlExchangeError::RefreshTokenRevoked);
                }
                if !id_jag
                    .granted_scopes()
                    .iter()
                    .all(|s| self.requested_scopes.as_slice().contains(s))
                {
                    return Err(SamlExchangeError::ScopeExpansion);
                }
                let rotated_refresh_token = if let Some(new_token) = rotated_token {
                    // Validate opaque token format and check family-wide reuse BEFORE
                    // checking the rotation ceiling so a replayed or non-rotated token
                    // on the boundary generation still triggers immediate family revocation.
                    let new_digest = validate_opaque_refresh_token(&new_token)?;
                    if !self.consumed_digests.insert(new_digest.into_bytes()) {
                        // Reuse or non-rotation compromise invalidates the entire family.
                        self.revoked.store(true, Ordering::SeqCst);
                        let _ = self.external_revocation.cancel();
                        return Err(SamlExchangeError::RefreshTokenReuseDetected);
                    }
                    let next_generation = self
                        .generation
                        .checked_add(1)
                        .ok_or(SamlExchangeError::RefreshTokenRotationExhausted)?;
                    if next_generation - 1 > u64::from(self.max_rotations) {
                        return Err(SamlExchangeError::RefreshTokenRotationExhausted);
                    }
                    let mut rotated_expiry = received_at
                        .checked_add(max_rotated_refresh_lifetime)
                        .ok_or(SamlExchangeError::AssertionExpired)?
                        .min(self.saml_effective_expires_at);
                    if let Some(md_exp) = self.metadata_valid_until {
                        rotated_expiry = rotated_expiry.min(md_exp);
                    }
                    if rotated_expiry <= received_at {
                        return Err(SamlExchangeError::AssertionExpired);
                    }
                    Some(SamlRefreshTokenCustody {
                        token: new_token,
                        token_digest: new_digest,
                        consumed_digests: self.consumed_digests,
                        generation: next_generation,
                        max_rotations: self.max_rotations,
                        revoked: self.revoked,
                        external_revocation: self.external_revocation,
                        profile: self.profile,
                        response_policy: self.response_policy,
                        granted_scopes: self.granted_refresh_scopes,
                        saml_identity: self.saml_identity.clone(),
                        saml_policy_generation: self.saml_policy_generation,
                        saml_assertion: self.saml_assertion.clone(),
                        saml_metadata_digest: self.saml_metadata_digest,
                        metadata_valid_until: self.metadata_valid_until,
                        saml_effective_expires_at: self.saml_effective_expires_at,
                        saml_tenant_attribute_name: self.saml_tenant_attribute_name.clone(),
                        expires_at: rotated_expiry,
                    })
                } else {
                    None
                };
                // Clamp SAML validity to the earliest of the original SAML
                // assertion bound and the active refresh-token expiry so a
                // refresh token can never widen the original assertion bound.
                let effective_saml_bound =
                    self.saml_effective_expires_at.min(self.refresh_expires_at);
                let exchanged = SamlExchangedIdJag {
                    id_jag,
                    saml_identity: self.saml_identity,
                    saml_policy_generation: self.saml_policy_generation,
                    saml_assertion: self.saml_assertion,
                    saml_metadata_digest: self.saml_metadata_digest,
                    metadata_valid_until: self.metadata_valid_until,
                    saml_effective_expires_at: effective_saml_bound,
                    saml_tenant_attribute_name: self.saml_tenant_attribute_name,
                };
                Ok(EnterpriseResponseOutcome::Success {
                    value: SamlRefreshedIdJag {
                        id_jag: exchanged,
                        rotated_refresh_token,
                    },
                    cache,
                })
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                if denial.code() == super::response::EnterpriseOAuthErrorCode::InvalidGrant {
                    // RFC 6749 §5.2: an `invalid_grant` denial on a refresh-token
                    // exchange means the IdP revoked, expired, or flagged the grant;
                    // propagate revocation to every family handle observer.
                    self.revoked.store(true, Ordering::SeqCst);
                }
                Ok(EnterpriseResponseOutcome::Denied { denial, cache })
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                Ok(EnterpriseResponseOutcome::StepUpRequired { requirement, cache })
            }
        }
    }
}

/// Consumes a one-use [`SamlRefreshTokenCustody`] owner and builds the Stage 1b
/// confidential RFC 8693 refresh-token-to-ID-JAG `GuardedHttpRequest`
/// (`subject_token_type=urn:ietf:params:oauth:token-type:refresh_token`,
/// `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`).
pub fn build_saml_refresh_token_to_id_jag_request(
    custody: SamlRefreshTokenCustody,
    profile: &EnterpriseProfile,
    client_secret: &EnterpriseClientSecret,
    requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
    now: SystemTime,
) -> Result<(GuardedHttpRequest, PendingSamlRefreshIdJagExchange), SamlExchangeError> {
    build_saml_refresh_token_to_id_jag_request_with_secret(
        custody,
        profile,
        client_secret.as_str(),
        requested_scopes_override,
        now,
    )
}

pub(super) fn build_saml_refresh_token_to_id_jag_request_with_secret(
    custody: SamlRefreshTokenCustody,
    profile: &EnterpriseProfile,
    client_secret: &str,
    requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
    now: SystemTime,
) -> Result<(GuardedHttpRequest, PendingSamlRefreshIdJagExchange), SamlExchangeError> {
    if custody.is_revoked() {
        return Err(SamlExchangeError::RefreshTokenRevoked);
    }
    if custody.profile != *profile {
        return Err(SamlExchangeError::ProfileMismatch);
    }
    if custody.metadata_valid_until.is_some_and(|exp| now >= exp) {
        return Err(SamlExchangeError::Verification(
            SamlVerificationError::Expired,
        ));
    }
    if now >= custody.expires_at {
        return Err(SamlExchangeError::AssertionExpired);
    }

    let effective_scopes = if let Some(override_scopes) = requested_scopes_override {
        let allowed = custody.granted_scopes.as_slice();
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
        custody.granted_scopes.clone()
    };

    let scope_wire = effective_scopes.as_wire_value();
    let mut fields: Vec<(&str, &str)> = vec![
        ("grant_type", TOKEN_EXCHANGE_GRANT),
        ("requested_token_type", ID_JAG_TOKEN_TYPE),
        ("subject_token_type", REFRESH_TOKEN_TYPE),
        ("subject_token", custody.token.as_str()),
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

    let pending = PendingSamlRefreshIdJagExchange {
        consumed_digests: custody.consumed_digests,
        generation: custody.generation,
        max_rotations: custody.max_rotations,
        revoked: custody.revoked,
        external_revocation: custody.external_revocation,
        profile: custody.profile,
        response_policy: custody.response_policy,
        granted_refresh_scopes: custody.granted_scopes,
        requested_scopes: effective_scopes,
        saml_identity: custody.saml_identity,
        saml_policy_generation: custody.saml_policy_generation,
        saml_assertion: custody.saml_assertion,
        saml_metadata_digest: custody.saml_metadata_digest,
        metadata_valid_until: custody.metadata_valid_until,
        saml_effective_expires_at: custody.saml_effective_expires_at,
        saml_tenant_attribute_name: custody.saml_tenant_attribute_name,
        refresh_expires_at: custody.expires_at,
    };
    Ok((request, pending))
}

const MAX_SAML_MAPPING_TEXT_BYTES: usize = 255;
const MAX_SAML_MAPPING_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// One explicit, operator-reviewed preexisting mapping joining a SAML 2.0
/// assertion principal (`<saml:NameID>`) and its Stage-1 ID-JAG subject to an
/// existing local account. Equal subject strings alone never synthesize a row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreexistingSamlSubjectMapping {
    pub saml_subject: String,
    pub id_jag_subject: String,
    pub resource_audience_subject: Option<String>,
    pub local_subject: String,
}

#[allow(clippy::struct_field_names)]
struct SamlSubjectMappingRow {
    id_jag_subject: String,
    resource_audience_subject: Option<String>,
    local_subject: String,
}

/// Reviewed, immutable, branch-isolated subject-mapping table for SAML 2.0
/// Stage-2 ID-JAG redemption.
///
/// Explicitly enforces `EnterpriseAuthBranch::Saml`: an OIDC
/// [`NormalizedEnterpriseIdentity`] can never resolve against this table, and
/// equal subject strings without a preexisting reviewed row fail closed.
pub struct SamlSubjectMappingTable {
    profile: EnterpriseProfile,
    snapshot: EnterpriseIdentitySnapshotKey,
    idp_tenant: SamlTenantPolicy,
    resource_as_tenant: Option<String>,
    reviewed_at: SystemTime,
    review_expires_at: SystemTime,
    review_deadline: Instant,
    records: BTreeMap<String, SamlSubjectMappingRow>,
}

fn valid_saml_mapping_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_system_time(buf: &mut Vec<u8>, time: SystemTime) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => {
            buf.push(1);
            buf.extend_from_slice(&d.as_secs().to_be_bytes());
            buf.extend_from_slice(&d.subsec_nanos().to_be_bytes());
        }
        Err(err) => {
            let d = err.duration();
            buf.push(0);
            buf.extend_from_slice(&d.as_secs().to_be_bytes());
            buf.extend_from_slice(&d.subsec_nanos().to_be_bytes());
        }
    }
}

fn push_opt_len_prefixed(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            buf.push(1);
            push_len_prefixed(buf, s.as_bytes());
        }
        None => buf.push(0),
    }
}

impl SamlSubjectMappingTable {
    /// Imports an operator-reviewed SAML subject mapping snapshot for one
    /// fixed `EnterpriseProfile`. Performs no network or storage I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn from_trusted_mappings(
        profile: &EnterpriseProfile,
        snapshot_id: impl Into<String>,
        snapshot_generation: u64,
        idp_tenant: SamlTenantPolicy,
        resource_as_tenant: Option<String>,
        reviewed_at: SystemTime,
        review_expires_at: SystemTime,
        mappings: Vec<PreexistingSamlSubjectMapping>,
        now: SystemTime,
    ) -> Result<Self, EnterpriseIdentityError> {
        let snapshot_id = snapshot_id.into();
        if snapshot_generation == 0 || !valid_saml_mapping_text(&snapshot_id, 256) {
            return Err(EnterpriseIdentityError::InvalidSnapshot);
        }
        if now < reviewed_at {
            return Err(EnterpriseIdentityError::InvalidSnapshot);
        }
        if now >= review_expires_at {
            return Err(EnterpriseIdentityError::ExpiredSnapshot);
        }
        let lifetime = review_expires_at
            .duration_since(reviewed_at)
            .map_err(|_| EnterpriseIdentityError::InvalidSnapshot)?;
        if lifetime.is_zero() || lifetime > MAX_ENTERPRISE_IDENTITY_REVIEW_LIFETIME {
            return Err(EnterpriseIdentityError::InvalidSnapshot);
        }
        let remaining = review_expires_at
            .duration_since(now)
            .map_err(|_| EnterpriseIdentityError::ExpiredSnapshot)?;
        let review_deadline = Instant::now()
            .checked_add(remaining)
            .ok_or(EnterpriseIdentityError::InvalidSnapshot)?;

        if let SamlTenantPolicy::Exact(ref tenant) = idp_tenant {
            if !valid_saml_mapping_text(tenant, 256) {
                return Err(EnterpriseIdentityError::InvalidConfiguration);
            }
        }
        if let Some(ref tenant) = resource_as_tenant {
            if !valid_saml_mapping_text(tenant, 256) {
                return Err(EnterpriseIdentityError::InvalidConfiguration);
            }
        }
        if mappings.is_empty() {
            return Err(EnterpriseIdentityError::InvalidConfiguration);
        }
        if mappings.len() > MAX_ENTERPRISE_SUBJECT_MAPPINGS {
            return Err(EnterpriseIdentityError::CapacityExceeded);
        }

        let mut records = BTreeMap::new();
        for mapping in mappings {
            if !valid_saml_mapping_text(&mapping.saml_subject, MAX_SAML_SUBJECT_BYTES)
                || !valid_saml_mapping_text(&mapping.id_jag_subject, MAX_SAML_MAPPING_TEXT_BYTES)
                || !valid_saml_mapping_text(&mapping.local_subject, MAX_SAML_MAPPING_TEXT_BYTES)
            {
                return Err(EnterpriseIdentityError::InvalidMapping);
            }
            if let Some(ref aud_sub) = mapping.resource_audience_subject {
                if !valid_saml_mapping_text(aud_sub, MAX_SAML_MAPPING_TEXT_BYTES) {
                    return Err(EnterpriseIdentityError::InvalidMapping);
                }
            }
            if records
                .insert(
                    mapping.saml_subject,
                    SamlSubjectMappingRow {
                        id_jag_subject: mapping.id_jag_subject,
                        resource_audience_subject: mapping.resource_audience_subject,
                        local_subject: mapping.local_subject,
                    },
                )
                .is_some()
            {
                return Err(EnterpriseIdentityError::DuplicateMapping);
            }
        }

        let mut digest_input = Vec::with_capacity(512);
        push_len_prefixed(
            &mut digest_input,
            b"fastmcp-saml-subject-mapping-snapshot-v1",
        );
        push_len_prefixed(&mut digest_input, snapshot_id.as_bytes());
        digest_input.extend_from_slice(&snapshot_generation.to_be_bytes());
        push_system_time(&mut digest_input, reviewed_at);
        push_system_time(&mut digest_input, review_expires_at);
        push_len_prefixed(&mut digest_input, profile.idp_issuer().as_bytes());
        push_len_prefixed(&mut digest_input, profile.idp_client_id().as_bytes());
        digest_input.extend_from_slice(&profile.id_jag_key_generation().to_be_bytes());
        push_len_prefixed(&mut digest_input, profile.resource_as_issuer().as_bytes());
        push_len_prefixed(
            &mut digest_input,
            profile.resource_as_client_id().as_bytes(),
        );
        push_len_prefixed(&mut digest_input, profile.resource().as_str().as_bytes());
        match &idp_tenant {
            SamlTenantPolicy::SingleTenant => push_len_prefixed(&mut digest_input, b"single"),
            SamlTenantPolicy::Exact(t) => {
                push_len_prefixed(&mut digest_input, b"exact");
                push_len_prefixed(&mut digest_input, t.as_bytes());
            }
        }
        push_opt_len_prefixed(&mut digest_input, resource_as_tenant.as_deref());
        for (saml_sub, row) in &records {
            push_len_prefixed(&mut digest_input, saml_sub.as_bytes());
            push_len_prefixed(&mut digest_input, row.id_jag_subject.as_bytes());
            push_opt_len_prefixed(&mut digest_input, row.resource_audience_subject.as_deref());
            push_len_prefixed(&mut digest_input, row.local_subject.as_bytes());
        }
        let snapshot_digest = sha256_bounded(&digest_input, MAX_SAML_MAPPING_SNAPSHOT_BYTES)
            .map_err(|_| EnterpriseIdentityError::CapacityExceeded)?;
        let snapshot = EnterpriseIdentitySnapshotKey::new_for_branch(
            snapshot_id,
            snapshot_generation,
            snapshot_digest,
        );

        Ok(Self {
            profile: profile.clone(),
            snapshot,
            idp_tenant,
            resource_as_tenant,
            reviewed_at,
            review_expires_at,
            review_deadline,
            records,
        })
    }

    /// Returns the branch-domain-separated snapshot identity key suitable for
    /// binding protected credential providers and [`super::http::EnterpriseHttpPolicy`].
    #[must_use]
    pub const fn snapshot(&self) -> &EnterpriseIdentitySnapshotKey {
        &self.snapshot
    }

    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        self.snapshot.id()
    }

    #[must_use]
    pub const fn snapshot_generation(&self) -> u64 {
        self.snapshot.generation()
    }

    #[must_use]
    pub const fn snapshot_digest(&self) -> Sha256Digest {
        self.snapshot.digest()
    }

    #[must_use]
    pub const fn review_expires_at(&self) -> SystemTime {
        self.review_expires_at
    }

    #[must_use]
    pub const fn review_deadline(&self) -> Instant {
        self.review_deadline
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Resolves a SAML-branch identity and its Stage-1 signed ID-JAG against an
    /// explicit preexisting reviewed row. Fails closed on OIDC identities,
    /// snapshot mismatch, expiry, tenancy mismatch, or missing mapping row.
    pub fn resolve(
        &self,
        profile: &EnterpriseProfile,
        saml_identity: &NormalizedEnterpriseIdentity,
        id_jag: &VerifiedIdJag,
        expected_snapshot_digest: Sha256Digest,
        checked_at: SystemTime,
    ) -> Result<SamlSubjectBinding, EnterpriseIdentityError> {
        if saml_identity.branch() != EnterpriseAuthBranch::Saml {
            return Err(EnterpriseIdentityError::TokenBindingMismatch);
        }
        if self.snapshot.digest() != expected_snapshot_digest {
            return Err(EnterpriseIdentityError::SnapshotMismatch);
        }
        if self.profile != *profile {
            return Err(EnterpriseIdentityError::ProfileMismatch);
        }
        if checked_at < self.reviewed_at || checked_at >= self.review_expires_at {
            return Err(EnterpriseIdentityError::ExpiredSnapshot);
        }
        if saml_identity.issuer() != profile.idp_issuer()
            || id_jag.issuer() != profile.idp_issuer()
            || id_jag.audience() != profile.resource_as_issuer()
            || id_jag.client_id() != profile.resource_as_client_id()
            || id_jag.resource() != Some(profile.resource().as_str())
        {
            return Err(EnterpriseIdentityError::TokenBindingMismatch);
        }
        let idp_tenant_ok = match (
            &self.idp_tenant,
            saml_identity.tenant(),
            id_jag.idp_tenant(),
        ) {
            (SamlTenantPolicy::SingleTenant, None, None) => true,
            (SamlTenantPolicy::Exact(expected), Some(saml_t), Some(jag_t)) => {
                saml_t == expected && jag_t.as_str() == expected
            }
            _ => false,
        };
        if !idp_tenant_ok
            || id_jag.resource_tenant().map(|t| t.as_str()) != self.resource_as_tenant.as_deref()
        {
            return Err(EnterpriseIdentityError::TenantMismatch);
        }
        if id_jag.expires_at() <= checked_at {
            return Err(EnterpriseIdentityError::TokenTimeInvalid);
        }
        let Some(row) = self.records.get(saml_identity.subject()) else {
            return Err(EnterpriseIdentityError::MappingUnavailable);
        };
        if row.id_jag_subject != id_jag.subject().as_str()
            || row.resource_audience_subject.as_deref()
                != id_jag.audience_subject().map(|s| s.as_str())
        {
            return Err(EnterpriseIdentityError::MappingUnavailable);
        }

        let mut binding_input = Vec::with_capacity(256);
        push_len_prefixed(&mut binding_input, b"fastmcp-saml-subject-binding-v1");
        binding_input.extend_from_slice(self.snapshot.digest().as_bytes());
        binding_input.extend_from_slice(saml_identity.assertion_digest().as_bytes());
        binding_input.extend_from_slice(id_jag.compact_digest().as_bytes());
        push_len_prefixed(&mut binding_input, row.local_subject.as_bytes());
        let binding_digest = sha256_bounded(&binding_input, 16 * 1024)
            .map_err(|_| EnterpriseIdentityError::CapacityExceeded)?;

        Ok(SamlSubjectBinding {
            local_subject: row.local_subject.clone(),
            snapshot: self.snapshot.clone(),
            saml_digest: saml_identity.assertion_digest(),
            id_jag_digest: id_jag.compact_digest(),
            binding_digest,
            checked_at,
            expires_at: self.review_expires_at.min(id_jag.expires_at()),
        })
    }
}

impl fmt::Debug for SamlSubjectMappingTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlSubjectMappingTable")
            .field("snapshot_generation", &self.snapshot.generation())
            .field("record_count", &self.records.len())
            .finish_non_exhaustive()
    }
}

/// Reviewed same-flow SAML-to-ID-JAG subject binding enforced before Stage-2
/// Resource-AS token redemption.
#[derive(Clone)]
pub struct SamlSubjectBinding {
    local_subject: String,
    snapshot: EnterpriseIdentitySnapshotKey,
    saml_digest: Sha256Digest,
    id_jag_digest: Sha256Digest,
    binding_digest: Sha256Digest,
    checked_at: SystemTime,
    expires_at: SystemTime,
}

impl SamlSubjectBinding {
    #[must_use]
    pub fn local_subject(&self) -> &str {
        &self.local_subject
    }

    #[must_use]
    pub const fn snapshot(&self) -> &EnterpriseIdentitySnapshotKey {
        &self.snapshot
    }

    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        self.snapshot.id()
    }

    #[must_use]
    pub const fn snapshot_generation(&self) -> u64 {
        self.snapshot.generation()
    }

    #[must_use]
    pub const fn snapshot_digest(&self) -> Sha256Digest {
        self.snapshot.digest()
    }

    #[must_use]
    pub const fn saml_digest(&self) -> Sha256Digest {
        self.saml_digest
    }

    #[must_use]
    pub const fn id_jag_digest(&self) -> Sha256Digest {
        self.id_jag_digest
    }

    #[must_use]
    pub const fn binding_digest(&self) -> Sha256Digest {
        self.binding_digest
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    pub(super) fn check(&self, now: SystemTime) -> Result<(), EnterpriseExchangeError> {
        if now < self.checked_at || now >= self.expires_at {
            return Err(EnterpriseExchangeError::SubjectMappingRejected(
                EnterpriseIdentityError::TokenTimeInvalid,
            ));
        }
        Ok(())
    }

    pub(super) fn clamp_expiry(&mut self, bound: SystemTime) {
        self.expires_at = self.expires_at.min(bound);
    }
}

impl fmt::Debug for SamlSubjectBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlSubjectBinding")
            .field("snapshot_generation", &self.snapshot.generation())
            .finish_non_exhaustive()
    }
}

/// Admitted final Stage-2 enterprise access token produced by the SAML 2.0
/// branch, paired with its branch-tagged identity, reviewed subject binding,
/// and sealed resource-bound bearer conversion.
pub struct SamlBoundAccessToken {
    response: EnterpriseAccessTokenResponse,
    profile: EnterpriseProfile,
    saml_identity: NormalizedEnterpriseIdentity,
    subject_binding: SamlSubjectBinding,
    saml_policy_generation: u64,
    received_at: SystemTime,
    expires_at_monotonic: Instant,
}

impl SamlBoundAccessToken {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        response: EnterpriseAccessTokenResponse,
        profile: EnterpriseProfile,
        saml_identity: NormalizedEnterpriseIdentity,
        subject_binding: SamlSubjectBinding,
        saml_policy_generation: u64,
        received_at: SystemTime,
        expires_at_monotonic: Instant,
    ) -> Self {
        Self {
            response,
            profile,
            saml_identity,
            subject_binding,
            saml_policy_generation,
            received_at,
            expires_at_monotonic,
        }
    }

    /// Inspects the admitted scope/resource/expiry metadata without exposing token bytes.
    #[must_use]
    pub const fn response(&self) -> &EnterpriseAccessTokenResponse {
        &self.response
    }

    /// The immutable `EnterpriseAuthBranch::Saml` identity from Stage 1.
    #[must_use]
    pub const fn saml_identity(&self) -> &NormalizedEnterpriseIdentity {
        &self.saml_identity
    }

    /// The reviewed SAML subject mapping enforced before Resource-AS dispatch.
    #[must_use]
    pub const fn subject_binding(&self) -> &SamlSubjectBinding {
        &self.subject_binding
    }

    #[must_use]
    pub const fn saml_policy_generation(&self) -> u64 {
        self.saml_policy_generation
    }

    #[must_use]
    pub const fn profile(&self) -> &EnterpriseProfile {
        &self.profile
    }

    /// Consumes this Stage-2 SAML grant and binds it to an explicit
    /// [`super::http::EnterpriseHttpPolicy`] for use with
    /// `ClientBuilder::http_bearer_credential`.
    ///
    /// Enforces exact policy profile match, exact SAML snapshot identity key
    /// match (refusing any OIDC policy with
    /// [`super::http::EnterpriseHttpPolicyError::IdentitySnapshotMismatch`]),
    /// metadata freshness clamping, policy-owner revocation propagation, and
    /// the `io.modelcontextprotocol/enterprise-managed-authorization` outgoing
    /// request declaration.
    pub fn into_http_credential(
        self,
        policy: &super::http::EnterpriseHttpPolicy,
        now_monotonic: Instant,
        received_at_wall: SystemTime,
    ) -> Result<BoundBearerCredential, super::http::EnterpriseHttpPolicyError> {
        use super::http::EnterpriseHttpPolicyError;

        policy.admit(&self.profile, self.subject_binding.snapshot())?;
        let credential = self
            .into_bound_bearer_credential(now_monotonic, received_at_wall)
            .map_err(|_| EnterpriseHttpPolicyError::CredentialUnavailable)?;
        let mut credential = credential
            .for_owner(policy.cancellation())
            .ok_or(EnterpriseHttpPolicyError::CredentialUnavailable)?;
        let deadline = credential
            .expires_at
            .ok_or(EnterpriseHttpPolicyError::CredentialUnavailable)?
            .min(policy.metadata_valid_until());
        if now_monotonic >= deadline || Instant::now() >= deadline {
            return Err(EnterpriseHttpPolicyError::CredentialUnavailable);
        }
        credential.expires_at = Some(deadline);
        credential.enterprise_request_binding = true;
        if credential.is_revoked() {
            return Err(EnterpriseHttpPolicyError::CredentialUnavailable);
        }
        Ok(credential)
    }

    /// Consumes this Stage-2 grant and binds it strictly to its exact HTTPS MCP
    /// resource URL with a monotonic deadline no later than the admitted expiry.
    /// Use [`Self::into_http_credential`] to also bind [`super::http::EnterpriseHttpPolicy`]
    /// revocation, metadata freshness, and the outgoing MCP enterprise declaration.
    pub fn into_bound_bearer_credential(
        self,
        now_monotonic: Instant,
        received_at_wall: SystemTime,
    ) -> Result<BoundBearerCredential, EnterpriseExchangeError> {
        if received_at_wall < self.received_at
            || now_monotonic >= self.expires_at_monotonic
            || Instant::now() >= self.expires_at_monotonic
            || self.response.resource() != self.profile.resource().as_str()
        {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        self.subject_binding.check(received_at_wall)?;
        let ttl = self
            .response
            .expires_at()
            .duration_since(received_at_wall)
            .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        if ttl.is_zero() {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        let deadline = now_monotonic
            .checked_add(ttl)
            .ok_or(EnterpriseExchangeError::CredentialBindingFailed)?
            .min(self.expires_at_monotonic);
        if deadline <= now_monotonic {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        let resource = CanonicalHttpUrl::parse(self.response.resource())
            .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        BoundBearerCredential::bind_with_expiry(
            resource,
            self.response.access_token_str(),
            deadline,
        )
        .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)
    }
}

impl fmt::Debug for SamlBoundAccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlBoundAccessToken")
            .field("saml_identity", &self.saml_identity)
            .field("resource", &self.response.resource())
            .field("granted_scopes", &self.response.granted_scopes())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(in crate::http_auth) mod tests {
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

    fn saml_subject_configuration(
        profile: &EnterpriseProfile,
    ) -> super::super::identity::EnterpriseSamlIdentityConfiguration {
        use super::super::identity::*;
        EnterpriseSamlIdentityConfiguration {
            snapshot: EnterpriseIdentitySnapshotConfiguration {
                id: "reviewed-saml-directory".into(),
                generation: 61,
                reviewed_at: now(),
                review_expires_at: now() + Duration::from_secs(600),
            },
            profile_policy_generation: profile.policy_generation(),
            trust_domains: EnterpriseIdentityTrustDomains {
                client: "idp-organization".into(),
                idp: "idp-organization".into(),
                resource_as: "resource-organization".into(),
            },
            idp_tenancy: EnterpriseIdpTenancyConfiguration::SingleTenant,
            resource_as_tenancy: EnterpriseResourceAsTenancyConfiguration::SingleTenant {
                identity: "resource-single".into(),
            },
            client_id_model: EnterpriseClientIdModel::Global {
                registrations: vec![EnterpriseGlobalClientRegistration {
                    client_id: profile.resource_as_client_id().into(),
                    resource_as_tenant: "resource-single".into(),
                    registration_generation: profile.resource_as_registration_generation(),
                }],
            },
            resource_as_relying_party: ResourceAsIdpRelyingPartyConfiguration {
                relying_party: EnterpriseOidcRelyingPartyConfiguration {
                    issuer: profile.idp_issuer().into(),
                    tenant: None,
                    client_id: "resource-as-sso-rp".into(),
                    registration_generation: 51,
                    subject_type: EnterpriseOidcSubjectType::Pairwise,
                    redirect_uris: vec!["https://as.example/oidc/callback".into()],
                },
                resource_as_issuer: profile.resource_as_issuer().into(),
                resource_as_tenant: "resource-single".into(),
            },
            tenant_relationship: EnterpriseTenantRelationshipConfiguration {
                idp_tenant: None,
                resource_as_tenant: "resource-single".into(),
                generation: 52,
            },
            cross_domain_binding_generation: 53,
            subject_continuity_generation: 54,
            name_id_format: Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into()),
        }
    }

    fn saml_subject_row() -> super::super::identity::PreexistingEnterpriseSubjectMapping {
        super::super::identity::PreexistingEnterpriseSubjectMapping {
            client_subject: "alice-corp".into(),
            resource_subject: "alice-resource-sub".into(),
            resource_audience_subject: None,
            local_subject: "preexisting-saml-account".into(),
        }
    }

    fn saml_id_jag_body() -> Vec<u8> {
        saml_id_jag_body_for_resource("https://mcp.example/mcp")
    }

    fn saml_id_jag_body_for_resource(resource: &str) -> Vec<u8> {
        let assertion = sign_rs256_jwt(
            ID_JAG_PRIVATE_KEY_PKCS8,
            &json!({"alg":"RS256","typ":"oauth-id-jag+jwt","kid":"id-jag-key-1"}),
            &json!({
                "iss":IDP_ISSUER,"sub":"alice-resource-sub","aud":"https://as.example",
                "client_id":"native-resource","jti":"reserved-saml-jag",
                "iat":NOW_SECS-10,"exp":NOW_SECS+180,
                "resource":resource,"scope":"read"
            }),
        );
        serde_json::to_vec(&json!({
            "access_token":assertion,"issued_token_type":ID_JAG_TOKEN_TYPE,
            "token_type":"N_A","expires_in":180,"scope":"read"
        }))
        .unwrap()
    }

    fn saml_access_body() -> serde_json::Value {
        json!({
            "access_token":"saml-final-opaque-token","token_type":"Bearer",
            "resource":"https://mcp.example/mcp","scope":"read","expires_in":600
        })
    }

    async fn reserve_test_saml(
        cx: &asupersync::Cx,
        replay: &super::super::replay::tests::ExchangeReplayFixture,
        profile: &EnterpriseProfile,
        policy: &SamlIdentityProviderPolicy,
        assertion_id: &str,
    ) -> Result<
        super::super::replay::ReservedSamlAssertionGrant,
        super::super::replay::IdentityAssertionReplayError,
    > {
        let local_replay = SamlAssertionReplayGuard::new(4).unwrap();
        let xml = sign_saml_assertion_xml(assertion_id, "alice-corp");
        let grant = policy
            .admit_assertion_grant(profile, &xml, Some("_authn_req_1"), &local_replay, now())
            .unwrap();
        replay
            .owner()
            .reserve_saml(
                cx,
                profile,
                grant,
                super::super::replay::IdentityAssertionFlowEvidence::new([71; 32], [72; 32])
                    .unwrap(),
                now(),
                asupersync::types::Time::from_nanos(cx.now().as_nanos() + 5_000_000_000),
            )
            .await
    }

    async fn exchange_test_saml(
        cx: &asupersync::Cx,
        replay: &super::super::replay::tests::ExchangeReplayFixture,
        driver: &super::super::response::EnterpriseExchangeDriver,
        profile: &EnterpriseProfile,
        policy: &SamlIdentityProviderPolicy,
        assertion_id: &str,
    ) -> super::super::response::ReservedSamlExchangedIdJag {
        let reserved = reserve_test_saml(cx, replay, profile, policy, assertion_id)
            .await
            .unwrap();
        assert_eq!(reserved.evidence().branch(), EnterpriseAuthBranch::Saml);
        assert_eq!(reserved.evidence().oidc_key_generation(), 0);
        assert_eq!(reserved.evidence().saml().unwrap().key_generation(), 41);
        let secret = EnterpriseClientSecret::try_new("reserved-saml-idp-secret").unwrap();
        let keys = id_jag_keys_for_profile(profile);
        let (outcome, _) = driver
            .exchange_reserved_saml_grant_for_id_jag(
                cx,
                reserved,
                &secret,
                &keys,
                TenantExpectation::SingleTenant,
                ResourceTenantExpectation::SingleTenant,
                None,
                now(),
            )
            .await
            .unwrap();
        match outcome {
            EnterpriseResponseOutcome::Success { value, .. } => value,
            _ => panic!("expected a verified SAML ID-JAG success"),
        }
    }

    async fn final_saml_token_for_http(
        cx: &asupersync::Cx,
        resource: &CanonicalHttpUrl,
        assertion_id: &str,
    ) -> (
        super::super::response::EnterpriseSamlBoundAccessToken,
        super::super::identity::EnterpriseSamlSubjectMappingTable,
        super::super::replay::tests::ExchangeReplayFixture,
    ) {
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            profile_for_http_resource,
        };
        use std::sync::Arc;

        let profile = profile_for_http_resource(
            &["read"],
            EnterpriseClientAuthentication::ClientSecretBasic,
            EnterpriseClientAuthentication::ClientSecretPost,
            resource.as_str(),
            30,
        );
        let policy = saml_policy(&saml_metadata_xml());
        let mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
            &profile,
            &policy,
            saml_subject_configuration(&profile),
            vec![saml_subject_row()],
            now(),
        )
        .unwrap();
        let replay = ExchangeReplayFixture::new(cx);
        let mut access_body = saml_access_body();
        access_body["resource"] = json!(resource.as_str());
        let poster = ScriptedExchangePoster::new(vec![
            Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                saml_id_jag_body_for_resource(resource.as_str()),
            )),
            Ok(ok_exchange_response(
                "as.example",
                "test-root-rev-1",
                serde_json::to_vec(&access_body).unwrap(),
            )),
        ]);
        let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
        let exchanged = Box::pin(exchange_test_saml(
            cx,
            &replay,
            &driver,
            &profile,
            &policy,
            assertion_id,
        ))
        .await;
        let secret = EnterpriseClientSecret::try_new("reserved-saml-resource-secret").unwrap();
        let (outcome, _) = driver
            .exchange_reserved_saml_id_jag_for_access_token(
                cx,
                exchanged,
                &mappings,
                mappings.snapshot(),
                &secret,
                now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        let EnterpriseResponseOutcome::Success { value: token, .. } = outcome else {
            panic!("expected a durably reserved final SAML grant");
        };
        assert_eq!(token.response().resource(), resource.as_str());
        assert_eq!(token.subject_binding().snapshot(), mappings.snapshot());
        assert_eq!(
            token.subject_binding().identity().branch(),
            EnterpriseAuthBranch::Saml
        );
        assert_eq!(poster.take_recorded().len(), 2);
        assert_eq!(replay.reserved_aliases(), 2);
        (token, mappings, replay)
    }

    /// The signed ID-JAG, reviewed profile, final response and credential all
    /// name the TLS peer's original resource. Only the external IdP/resource-AS
    /// transport is scripted; no admitted credential is retargeted for the test.
    pub(in crate::http_auth) struct HttpSamlExchangeCredentialFixture {
        owner: super::super::http::EnterpriseHttpPolicy,
        credential: BoundBearerCredential,
        replay: super::super::replay::tests::ExchangeReplayFixture,
    }

    impl HttpSamlExchangeCredentialFixture {
        pub(in crate::http_auth) fn credential(&self) -> BoundBearerCredential {
            self.credential.clone()
        }

        pub(in crate::http_auth) fn revoke(&self) {
            self.owner.revoke();
        }

        pub(in crate::http_auth) async fn quarantine(&self, cx: &asupersync::Cx) {
            self.replay.quarantine(cx).await;
        }
    }

    pub(in crate::http_auth) async fn http_saml_exchange_credential_for_test(
        cx: &asupersync::Cx,
        resource: &CanonicalHttpUrl,
        assertion_id: &str,
    ) -> HttpSamlExchangeCredentialFixture {
        use super::super::http::EnterpriseHttpPolicy;

        let (token, mappings, replay) = final_saml_token_for_http(cx, resource, assertion_id).await;
        let deadline = Instant::now() + Duration::from_secs(90);
        let owner = EnterpriseHttpPolicy::new(
            token.profile().clone(),
            mappings.snapshot().clone(),
            deadline,
            deadline,
        )
        .unwrap();
        let credential = token
            .into_http_credential(&owner, Instant::now(), now() + Duration::from_secs(1))
            .unwrap();
        assert_eq!(credential.resource(), resource);
        assert!(credential.requires_enterprise_declaration());
        HttpSamlExchangeCredentialFixture {
            owner,
            credential,
            replay,
        }
    }

    fn saml_http_request(
        resource: &CanonicalHttpUrl,
        settings: Option<serde_json::Value>,
        credential: &BoundBearerCredential,
    ) -> crate::http_executor::ModernHttpRequest {
        use super::super::http::ENTERPRISE_AUTHORIZATION_EXTENSION_ID;

        let mut body = json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/list",
            "params":{"_meta":{
                "io.modelcontextprotocol/protocolVersion":fastmcp_protocol::FINAL_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities":{"extensions":{}}
            }}
        });
        if let Some(settings) = settings {
            body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                [ENTERPRISE_AUTHORIZATION_EXTENSION_ID] = settings;
        }
        crate::http_executor::ModernHttpRequest::new(
            resource.as_str(),
            serde_json::to_vec(&body).unwrap(),
            fastmcp_protocol::FINAL_PROTOCOL_VERSION,
            "tools/list",
            None,
        )
        .unwrap()
        .with_authorization(credential)
    }

    fn has_saml_authorization(request: &crate::http_executor::ModernHttpRequest) -> bool {
        request.headers().iter().any(|(name, value)| {
            name == "Authorization" && value == "Bearer saml-final-opaque-token"
        })
    }

    #[test]
    fn durable_saml_http_binding_retains_policy_scope_snapshot_and_deadlines() {
        use super::super::http::{EnterpriseHttpPolicy, EnterpriseHttpPolicyError};
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::response::tests::{run_exchange_async, subject_mappings};

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            for changed in [
                "baseline", "scope", "oidc", "mapping", "wall", "metadata", "expiry", "original",
                "baseline",
            ] {
                let (token, mappings, replay) =
                    final_saml_token_for_http(&cx, &resource, "_saml_http_binding").await;
                let mut profile = token.profile().clone();
                let mut snapshot = mappings.snapshot().clone();
                let expected = match changed {
                    "scope" => {
                        profile = enterprise_profile(&["read", "write"]);
                        Some(EnterpriseHttpPolicyError::ProfileMismatch)
                    }
                    "oidc" => {
                        snapshot = subject_mappings(&profile).snapshot().clone();
                        Some(EnterpriseHttpPolicyError::IdentitySnapshotMismatch)
                    }
                    "mapping" => {
                        let mut row = saml_subject_row();
                        row.local_subject = "different-preexisting-account".into();
                        snapshot = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                            &profile,
                            &saml_policy(&saml_metadata_xml()),
                            saml_subject_configuration(&profile),
                            vec![row],
                            now(),
                        )
                        .unwrap()
                        .snapshot()
                        .clone();
                        Some(EnterpriseHttpPolicyError::IdentitySnapshotMismatch)
                    }
                    "wall" | "metadata" | "expiry" => {
                        Some(EnterpriseHttpPolicyError::CredentialUnavailable)
                    }
                    _ => None,
                };
                let metadata_deadline = Instant::now()
                    + Duration::from_secs(if matches!(changed, "expiry" | "original") {
                        3600
                    } else {
                        60
                    });
                let owner = EnterpriseHttpPolicy::new(
                    profile,
                    snapshot,
                    metadata_deadline,
                    metadata_deadline + Duration::from_secs(30),
                )
                .unwrap();
                let monotonic = match changed {
                    "metadata" => metadata_deadline,
                    "expiry" => Instant::now() + Duration::from_secs(600),
                    "original" => Instant::now() + Duration::from_secs(30),
                    _ => Instant::now(),
                };
                let wall = if changed == "wall" {
                    now()
                } else {
                    now() + Duration::from_secs(1)
                };
                let original_latest = Instant::now() + Duration::from_secs(180);
                let result = token.into_http_credential(&owner, monotonic, wall);
                if let Some(expected) = expected {
                    assert_eq!(result.err(), Some(expected), "changed input: {changed}");
                } else {
                    let credential = result.unwrap();
                    if changed == "original" {
                        assert!(credential.expires_at().unwrap() <= original_latest);
                        assert!(credential.expires_at().unwrap() < metadata_deadline);
                    } else {
                        assert_eq!(credential.expires_at(), Some(metadata_deadline));
                    }
                    assert!(credential.requires_enterprise_declaration());
                    assert!(credential.authorization_for_target(&resource).is_none());
                    assert!(has_saml_authorization(&saml_http_request(
                        &resource,
                        Some(json!({})),
                        &credential,
                    )));
                    for settings in [
                        None,
                        Some(json!(null)),
                        Some(json!(true)),
                        Some(json!({"enabled":true})),
                    ] {
                        assert!(!has_saml_authorization(&saml_http_request(
                            &resource,
                            settings,
                            &credential,
                        )));
                        assert!(
                            has_saml_authorization(&saml_http_request(
                                &resource,
                                Some(json!({})),
                                &credential,
                            )),
                            "the unchanged declaration must remain usable"
                        );
                    }
                    let other = CanonicalHttpUrl::parse("https://mcp.example/other").unwrap();
                    assert!(!has_saml_authorization(&saml_http_request(
                        &other,
                        Some(json!({})),
                        &credential,
                    )));
                    assert_eq!(
                        EnterpriseHttpPolicy::new(
                            owner.profile().clone(),
                            owner.identity_snapshot().clone(),
                            Instant::now(),
                            metadata_deadline,
                        )
                        .err(),
                        Some(EnterpriseHttpPolicyError::StaleMetadata),
                    );
                    assert!(has_saml_authorization(&saml_http_request(
                        &resource,
                        Some(json!({})),
                        &credential,
                    )));
                }
                assert_eq!(
                    replay.reserved_aliases(),
                    2,
                    "HTTP conversion must not reopen replay aliases"
                );
            }
        });
    }

    #[test]
    fn durable_saml_http_binding_keeps_policy_and_restore_fences_across_clones() {
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::response::tests::{profile_for_http_resource, run_exchange_async};

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            for fence in ["revoke", "drop", "replace", "restore"] {
                let primary =
                    http_saml_exchange_credential_for_test(&cx, &resource, "_saml_http_primary")
                        .await;
                let independent = http_saml_exchange_credential_for_test(
                    &cx,
                    &resource,
                    "_saml_http_independent",
                )
                .await;
                let credential = primary.credential();
                let sibling = credential.clone();
                let request = saml_http_request(&resource, Some(json!({})), &credential);
                drop(credential.clone());
                drop(request.clone());
                assert!(!sibling.is_revoked());
                assert!(has_saml_authorization(&request));
                let HttpSamlExchangeCredentialFixture { owner, replay, .. } = primary;
                let mut owner = Some(owner);
                match fence {
                    "revoke" => owner.as_ref().unwrap().revoke(),
                    "drop" => drop(owner.take()),
                    "restore" => replay.quarantine(&cx).await,
                    "replace" => {
                        let profile = profile_for_http_resource(
                            &["read"],
                            EnterpriseClientAuthentication::ClientSecretBasic,
                            EnterpriseClientAuthentication::ClientSecretPost,
                            resource.as_str(),
                            31,
                        );
                        let mut configuration = saml_subject_configuration(&profile);
                        configuration.snapshot.generation += 1;
                        let mappings =
                            EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                                &profile,
                                &saml_policy(&saml_metadata_xml()),
                                configuration,
                                vec![saml_subject_row()],
                                now(),
                            )
                            .unwrap();
                        let deadline = Instant::now() + Duration::from_secs(90);
                        owner
                            .as_mut()
                            .unwrap()
                            .replace(profile, mappings.snapshot().clone(), deadline, deadline)
                            .unwrap();
                    }
                    _ => unreachable!(),
                }
                assert!(credential.is_revoked(), "missing {fence} fence");
                assert!(sibling.is_revoked(), "clone lost {fence} fence");
                assert!(!has_saml_authorization(&request));
                assert!(!has_saml_authorization(&saml_http_request(
                    &resource,
                    Some(json!({})),
                    &sibling,
                )));
                assert!(
                    has_saml_authorization(&saml_http_request(
                        &resource,
                        Some(json!({})),
                        &independent.credential(),
                    )),
                    "{fence} must not invalidate an independent exchange/policy owner"
                );
                assert_eq!(replay.reserved_aliases(), 2);
            }
        });
    }

    #[test]
    fn durable_saml_driver_completes_both_exchanges_and_retains_bearer_provenance() {
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response, run_exchange_async,
        };
        use fastmcp_core::CanonicalHttpUrl;
        use std::sync::Arc;
        use std::time::Instant;

        // Real driver/admission/restore paths with a scripted external HTTPS
        // boundary. This fixture makes no external IdP deployment attestation.
        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let profile = enterprise_profile(&["read"]);
            let policy = saml_policy(&saml_metadata_xml());
            let mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let replay = ExchangeReplayFixture::new(&cx);
            let poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    saml_id_jag_body(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    serde_json::to_vec(&saml_access_body()).unwrap(),
                )),
            ]);
            let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
            let exchanged = exchange_test_saml(
                &cx,
                &replay,
                &driver,
                &profile,
                &policy,
                "_durable_saml_success",
            )
            .await;
            let saml_digest = exchanged.response().saml_assertion().assertion_digest();
            assert_eq!(
                exchanged.response().saml_metadata_digest(),
                policy.metadata_digest()
            );
            assert_eq!(exchanged.granted_scopes(), ["read"]);
            let secret = EnterpriseClientSecret::try_new("reserved-saml-resource-secret").unwrap();
            let (outcome, observation) = driver
                .exchange_reserved_saml_id_jag_for_access_token(
                    &cx,
                    exchanged,
                    &mappings,
                    mappings.snapshot(),
                    &secret,
                    now() + Duration::from_secs(1),
                )
                .await
                .unwrap();
            assert_eq!(observation.endpoint(), "https://as.example/token");
            let EnterpriseResponseOutcome::Success { value: token, .. } = outcome else {
                panic!("expected a usable final SAML bearer grant");
            };
            assert_eq!(token.response().resource(), "https://mcp.example/mcp");
            assert_eq!(token.response().granted_scopes(), ["read"]);
            assert!(token.response().expires_at() <= now() + Duration::from_secs(180));
            let binding = token.subject_binding();
            assert_eq!(binding.identity().branch(), EnterpriseAuthBranch::Saml);
            assert_eq!(binding.identity().issuer(), IDP_ISSUER);
            assert_eq!(binding.identity().tenant(), None);
            assert_eq!(binding.identity().subject(), "alice-corp");
            assert_eq!(binding.local_subject().as_str(), "preexisting-saml-account");
            assert_eq!(binding.saml_digest(), saml_digest);
            assert_eq!(binding.snapshot(), mappings.snapshot());
            assert_eq!(
                binding.name_id_format(),
                Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
            );
            let original_deadline = Instant::now() + Duration::from_secs(180);
            let credential = token
                .into_bound_bearer_credential(
                    Instant::now() + Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                )
                .unwrap();
            assert!(credential.expires_at().unwrap() <= original_deadline);
            let resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            let other = CanonicalHttpUrl::parse("https://mcp.example/another").unwrap();
            assert_eq!(
                credential.authorization_for_target(&resource).as_deref(),
                Some("Bearer saml-final-opaque-token")
            );
            assert!(credential.authorization_for_target(&other).is_none());
            let sibling = credential.clone();
            let posted = poster.take_recorded();
            assert_eq!(posted.len(), 2);
            assert_eq!(
                (&*posted[0].host, &*posted[1].host),
                ("idp.example", "as.example")
            );
            assert!(
                posted[0].body.contains(
                    "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Asaml2"
                )
            );
            assert!(
                posted[1]
                    .body
                    .contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer")
            );
            for field in posted[1].body.split('&') {
                let (key, _) = field.split_once('=').unwrap();
                assert!(["grant_type", "assertion", "client_id", "client_secret"].contains(&key));
            }
            assert_eq!(replay.reserved_aliases(), 2);
            replay.quarantine(&cx).await;
            assert!(credential.is_revoked());
            assert!(sibling.is_revoked());
            assert!(sibling.authorization_for_target(&resource).is_none());
            assert_eq!(replay.reserved_aliases(), 2);
        });
    }

    #[test]
    fn durable_saml_replay_cannot_be_reset_by_local_guards_assertion_content_or_flow() {
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::replay::{IdentityAssertionFlowEvidence, IdentityAssertionReplayError};
        use super::super::response::tests::run_exchange_async;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let profile = enterprise_profile(&["read"]);
            let policy = saml_policy(&saml_metadata_xml());
            let replay = ExchangeReplayFixture::new(&cx);
            let first = reserve_test_saml(&cx, &replay, &profile, &policy, "_durable_saml_once")
                .await
                .unwrap();
            assert_eq!(
                first.evidence().retain_until(),
                first.assertion().not_on_or_after()
                    + fastmcp_protocol::jose::enterprise::MAX_ENTERPRISE_CLOCK_SKEW
            );
            drop(first);
            assert!(matches!(
                reserve_test_saml(&cx, &replay, &profile, &policy, "_durable_saml_once").await,
                Err(IdentityAssertionReplayError::AlreadyReserved)
            ));
            let changed_xml =
                sign_saml_assertion_xml("_durable_saml_once", "different-signed-subject");
            let grant = policy
                .admit_assertion_grant(
                    &profile,
                    &changed_xml,
                    Some("_authn_req_1"),
                    &SamlAssertionReplayGuard::new(4).unwrap(),
                    now(),
                )
                .unwrap();
            let replayed = replay
                .owner()
                .reserve_saml(
                    &cx,
                    &profile,
                    grant,
                    IdentityAssertionFlowEvidence::new([83; 32], [84; 32]).unwrap(),
                    now(),
                    asupersync::types::Time::from_nanos(cx.now().as_nanos() + 5_000_000_000),
                )
                .await;
            assert!(matches!(
                replayed,
                Err(IdentityAssertionReplayError::AlreadyReserved)
            ));
            assert_eq!(replay.reserved_aliases(), 2);
            let next = reserve_test_saml(&cx, &replay, &profile, &policy, "_durable_saml_distinct")
                .await
                .unwrap();
            assert_eq!(next.evidence().branch(), EnterpriseAuthBranch::Saml);
            assert_eq!(replay.reserved_aliases(), 4);
        });
    }

    #[test]
    fn durable_saml_second_stage_requires_the_exact_reviewed_namespace_and_snapshot() {
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response, run_exchange_async,
            subject_mappings,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let profile = enterprise_profile(&["read"]);
            let policy = saml_policy(&saml_metadata_xml());
            for defect in [
                "missing-row",
                "different-subject",
                "nameid-format",
                "tenant-attribute",
                "policy-generation",
                "metadata",
                "oidc-snapshot",
            ] {
                let replay = ExchangeReplayFixture::new(&cx);
                let poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    saml_id_jag_body(),
                ))]);
                let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
                let exchanged = exchange_test_saml(
                    &cx,
                    &replay,
                    &driver,
                    &profile,
                    &policy,
                    &format!("_saml_mapping_{defect}"),
                )
                .await;
                let mut configuration = saml_subject_configuration(&profile);
                let mut row = saml_subject_row();
                let mut current_policy = policy.clone();
                if defect == "different-subject" {
                    row.resource_subject = "another-resource-subject".into();
                }
                if defect == "nameid-format" {
                    configuration.name_id_format = None;
                }
                if defect == "policy-generation" {
                    current_policy.config.policy_generation += 1;
                }
                if defect == "tenant-attribute" {
                    current_policy.config.tenant_attribute_name = Some("other-tenant".into());
                }
                if defect == "metadata" {
                    let metadata = String::from_utf8(saml_metadata_xml())
                        .unwrap()
                        .replace("2034-01-01", "2035-01-01");
                    let mut config = policy.config.clone();
                    config.pinned_metadata_digest =
                        sha256_bounded(metadata.as_bytes(), MAX_SAML_METADATA_BYTES).unwrap();
                    current_policy = SamlIdentityProviderPolicy::from_metadata_document(
                        config,
                        metadata.as_bytes(),
                        now(),
                    )
                    .unwrap();
                }
                let rows = if defect == "missing-row" {
                    vec![]
                } else {
                    vec![row]
                };
                let mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                    &profile,
                    &current_policy,
                    configuration,
                    rows,
                    now(),
                )
                .unwrap();
                if defect == "tenant-attribute" {
                    let original = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                        &profile,
                        &policy,
                        saml_subject_configuration(&profile),
                        vec![saml_subject_row()],
                        now(),
                    )
                    .unwrap();
                    assert_ne!(mappings.snapshot(), original.snapshot());
                }
                let expected_snapshot = if defect == "oidc-snapshot" {
                    subject_mappings(&profile).snapshot().clone()
                } else {
                    mappings.snapshot().clone()
                };
                let secret =
                    EnterpriseClientSecret::try_new("reserved-saml-resource-secret").unwrap();
                let result = driver
                    .exchange_reserved_saml_id_jag_for_access_token(
                        &cx,
                        exchanged,
                        &mappings,
                        &expected_snapshot,
                        &secret,
                        now() + Duration::from_secs(1),
                    )
                    .await;
                assert!(
                    matches!(
                        result,
                        Err(EnterpriseExchangeError::SubjectMappingRejected(_))
                    ),
                    "{defect}"
                );
                assert_eq!(
                    poster.take_recorded().len(),
                    1,
                    "{defect} must stop before Resource-AS dispatch"
                );
                assert_eq!(replay.reserved_aliases(), 2);
            }
        });
    }

    #[test]
    fn durable_saml_second_stage_refuses_redirect_tls_scope_and_resource_substitution() {
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response, run_exchange_async,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let profile = enterprise_profile(&["read"]);
            let policy = saml_policy(&saml_metadata_xml());
            let mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            for defect in ["redirect", "tls-peer", "scope", "resource"] {
                let replay = ExchangeReplayFixture::new(&cx);
                let mut body = saml_access_body();
                if defect == "scope" {
                    body["scope"] = json!("write");
                }
                if defect == "resource" {
                    body["resource"] = json!("https://other.example/mcp");
                }
                let host = if defect == "tls-peer" {
                    "other.example"
                } else {
                    "as.example"
                };
                let mut response = ok_exchange_response(
                    host,
                    "test-root-rev-1",
                    serde_json::to_vec(&body).unwrap(),
                );
                if defect == "redirect" {
                    response.status = 302;
                    response.redirect = Some(fastmcp_transport::GuardedHttpRedirect {
                        status: 302,
                        location: Some("https://other.example/token".into()),
                    });
                }
                let poster = ScriptedExchangePoster::new(vec![
                    Ok(ok_exchange_response(
                        "idp.example",
                        "test-root-rev-1",
                        saml_id_jag_body(),
                    )),
                    Ok(response),
                ]);
                let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
                let exchanged = exchange_test_saml(
                    &cx,
                    &replay,
                    &driver,
                    &profile,
                    &policy,
                    &format!("_saml_resource_{defect}"),
                )
                .await;
                let secret =
                    EnterpriseClientSecret::try_new("reserved-saml-resource-secret").unwrap();
                let error = driver
                    .exchange_reserved_saml_id_jag_for_access_token(
                        &cx,
                        exchanged,
                        &mappings,
                        mappings.snapshot(),
                        &secret,
                        now() + Duration::from_secs(1),
                    )
                    .await
                    .err()
                    .expect("planted Resource-AS defect must fail closed");
                match defect {
                    "redirect" => assert_eq!(error, EnterpriseExchangeError::RedirectRefused),
                    "tls-peer" => assert_eq!(error, EnterpriseExchangeError::EvidenceMismatch),
                    _ => assert!(matches!(
                        error,
                        EnterpriseExchangeError::ResponseRejected(_)
                    )),
                }
                assert_eq!(
                    poster.take_recorded().len(),
                    2,
                    "{defect} must not retry or follow redirects"
                );
                assert_eq!(replay.reserved_aliases(), 2);
            }
        });
    }

    #[test]
    fn durable_saml_restore_expiry_and_profile_changes_prevent_the_next_post() {
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response, run_exchange_async,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let profile = enterprise_profile(&["read"]);
            let policy = saml_policy(&saml_metadata_xml());
            let mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            for defect in ["restore", "expiry", "profile"] {
                let replay = ExchangeReplayFixture::new(&cx);
                let poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    saml_id_jag_body(),
                ))]);
                let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
                let exchanged = exchange_test_saml(
                    &cx,
                    &replay,
                    &driver,
                    &profile,
                    &policy,
                    &format!("_saml_stale_{defect}"),
                )
                .await;
                if defect == "restore" {
                    replay.quarantine(&cx).await;
                }
                let selected_profile = if defect == "profile" {
                    enterprise_profile(&["read", "write"])
                } else {
                    profile.clone()
                };
                let (final_driver, _) = driver_with_poster(selected_profile, Arc::clone(&poster));
                let received_at =
                    now() + Duration::from_secs(if defect == "expiry" { 181 } else { 1 });
                let secret =
                    EnterpriseClientSecret::try_new("reserved-saml-resource-secret").unwrap();
                let error = final_driver
                    .exchange_reserved_saml_id_jag_for_access_token(
                        &cx,
                        exchanged,
                        &mappings,
                        mappings.snapshot(),
                        &secret,
                        received_at,
                    )
                    .await
                    .err()
                    .expect("stale SAML authority must fail closed");
                if defect == "expiry" {
                    assert_eq!(
                        error,
                        EnterpriseExchangeError::ResponseRejected(
                            EnterpriseResponseError::InvalidLifetime
                        )
                    );
                }
                if defect == "profile" {
                    assert_eq!(
                        error,
                        EnterpriseExchangeError::ResponseRejected(
                            EnterpriseResponseError::PolicyBindingMismatch
                        )
                    );
                }
                assert_eq!(poster.take_recorded().len(), 1, "{defect}");
                assert_eq!(replay.reserved_aliases(), 2);
            }
            let replay = ExchangeReplayFixture::new(&cx);
            let reserved =
                reserve_test_saml(&cx, &replay, &profile, &policy, "_saml_restore_before_idp")
                    .await
                    .unwrap();
            replay.quarantine(&cx).await;
            let poster = ScriptedExchangePoster::new(vec![]);
            let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
            let secret = EnterpriseClientSecret::try_new("reserved-saml-idp-secret").unwrap();
            let keys = id_jag_keys_for_profile(&profile);
            let result = driver
                .exchange_reserved_saml_grant_for_id_jag(
                    &cx,
                    reserved,
                    &secret,
                    &keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await;
            assert!(result.is_err());
            assert!(poster.take_recorded().is_empty());
            assert_eq!(replay.reserved_aliases(), 2);
        });
    }

    #[test]
    fn durable_saml_original_authentication_age_cannot_be_extended_by_a_later_mapping() {
        use super::super::identity::{EnterpriseIdentityError, EnterpriseSamlSubjectMappingTable};
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response, run_exchange_async,
        };
        use std::sync::Arc;
        use std::time::Instant;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let profile = enterprise_profile(&["read"]);
            let current_policy = saml_policy(&saml_metadata_xml());
            let mut original_policy = current_policy.clone();
            // The signed AuthnInstant is 70 seconds before the fixed clock.
            // This original admission can authorize at most 30 more seconds.
            original_policy.config.max_authentication_age = Some(Duration::from_secs(100));
            let mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &current_policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            for expired in [false, true] {
                let replay = ExchangeReplayFixture::new(&cx);
                let poster = ScriptedExchangePoster::new(vec![
                    Ok(ok_exchange_response(
                        "idp.example",
                        "test-root-rev-1",
                        saml_id_jag_body(),
                    )),
                    Ok(ok_exchange_response(
                        "as.example",
                        "test-root-rev-1",
                        serde_json::to_vec(&saml_access_body()).unwrap(),
                    )),
                ]);
                let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
                let exchanged = exchange_test_saml(
                    &cx,
                    &replay,
                    &driver,
                    &profile,
                    &original_policy,
                    if expired {
                        "_saml_authn_age_expired"
                    } else {
                        "_saml_authn_age_live"
                    },
                )
                .await;
                assert_eq!(
                    exchanged.response().saml_effective_expires_at(),
                    now() + Duration::from_secs(30)
                );
                let secret =
                    EnterpriseClientSecret::try_new("reserved-saml-resource-secret").unwrap();
                let received_at = now() + Duration::from_secs(if expired { 31 } else { 1 });
                let result = driver
                    .exchange_reserved_saml_id_jag_for_access_token(
                        &cx,
                        exchanged,
                        &mappings,
                        mappings.snapshot(),
                        &secret,
                        received_at,
                    )
                    .await;
                if expired {
                    assert!(matches!(
                        result,
                        Err(EnterpriseExchangeError::SubjectMappingRejected(
                            EnterpriseIdentityError::TokenTimeInvalid
                        ))
                    ));
                    assert_eq!(poster.take_recorded().len(), 1);
                } else {
                    let (EnterpriseResponseOutcome::Success { value: token, .. }, _) =
                        result.unwrap()
                    else {
                        panic!("expected an admitted short-lived SAML grant");
                    };
                    assert_eq!(
                        token.response().expires_at(),
                        now() + Duration::from_secs(30)
                    );
                    let latest = Instant::now() + Duration::from_secs(30);
                    let credential = token
                        .into_bound_bearer_credential(Instant::now(), received_at)
                        .unwrap();
                    assert!(credential.expires_at().unwrap() <= latest);
                    assert_eq!(poster.take_recorded().len(), 2);
                }
                assert_eq!(replay.reserved_aliases(), 2);
            }
        });
    }

    #[test]
    fn saml_subject_mapping_requires_explicit_tenant_relationships_and_unique_rows() {
        use super::super::identity::{
            EnterpriseIdentityError, EnterpriseIdpTenancyConfiguration,
            EnterpriseSamlSubjectMappingTable,
        };
        let profile = enterprise_profile(&["read"]);
        let policy = saml_policy(&saml_metadata_xml());
        let mut tenant = saml_subject_configuration(&profile);
        tenant.idp_tenancy = EnterpriseIdpTenancyConfiguration::MultiTenant {
            tenant: "organization".into(),
        };
        tenant.tenant_relationship.idp_tenant = Some("organization".into());
        tenant.resource_as_relying_party.relying_party.tenant = Some("organization".into());
        assert!(matches!(
            EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                tenant,
                vec![saml_subject_row()],
                now(),
            ),
            Err(EnterpriseIdentityError::TenantMismatch)
        ));
        let mut relationship = saml_subject_configuration(&profile);
        relationship.tenant_relationship.generation = 0;
        assert!(matches!(
            EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                relationship,
                vec![saml_subject_row()],
                now(),
            ),
            Err(EnterpriseIdentityError::TenantMismatch)
        ));
        assert!(matches!(
            EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row(), saml_subject_row()],
                now(),
            ),
            Err(EnterpriseIdentityError::DuplicateMapping)
        ));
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

    #[test]
    fn full_two_stage_saml_to_id_jag_to_resource_as_access_token_and_bound_credential() {
        use crate::http_auth::enterprise::credentials::EnterpriseCredentialRole;
        use crate::http_auth::enterprise::credentials::tests::CredentialStoreFixture;
        use crate::http_auth::enterprise::identity::EnterpriseIdentityError;
        use crate::http_auth::enterprise::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            protected_exchange_provider, run_exchange_async, subject_mappings,
        };
        use asupersync::Cx;

        let md = saml_metadata_xml();
        let policy = saml_policy(&md);
        let prof = enterprise_profile(&["read"]);
        let replay = SamlAssertionReplayGuard::new(16).unwrap();
        let idp_secret = EnterpriseClientSecret::try_new("idp-two-stage-secret").unwrap();
        let resource_as_secret =
            EnterpriseClientSecret::try_new("resource-as-two-stage-secret").unwrap();
        let id_jag_keys = id_jag_keys_for_profile(&prof);

        let reviewed_at = UNIX_EPOCH + Duration::from_secs(NOW_SECS - 60);
        let review_expires_at = UNIX_EPOCH + Duration::from_secs(NOW_SECS + 3600);
        let saml_mappings = SamlSubjectMappingTable::from_trusted_mappings(
            &prof,
            "saml-review-snap-1",
            1,
            SamlTenantPolicy::SingleTenant,
            None,
            reviewed_at,
            review_expires_at,
            vec![PreexistingSamlSubjectMapping {
                saml_subject: "alice-corp".to_owned(),
                id_jag_subject: "alice-resource-sub".to_owned(),
                resource_audience_subject: None,
                local_subject: "local-account-alice-42".to_owned(),
            }],
            now(),
        )
        .expect("valid SAML subject mapping table");
        let snap_digest = saml_mappings.snapshot_digest();

        let signed_id_jag = sign_rs256_jwt(
            ID_JAG_PRIVATE_KEY_PKCS8,
            &json!({"alg": "RS256", "typ": "oauth-id-jag+jwt", "kid": "id-jag-key-1"}),
            &json!({
                "iss": IDP_ISSUER,
                "sub": "alice-resource-sub",
                "aud": "https://as.example",
                "client_id": "native-resource",
                "jti": "id-jag-stage2-1",
                "iat": NOW_SECS - 10,
                "exp": NOW_SECS + 180,
                "resource": "https://mcp.example/mcp",
                "scope": "read"
            }),
        );
        let id_jag_body = serde_json::to_vec(&json!({
            "access_token": signed_id_jag,
            "issued_token_type": ID_JAG_TOKEN_TYPE,
            "token_type": "N_A",
            "expires_in": 180,
            "scope": "read"
        }))
        .unwrap();
        let access_token_body = serde_json::to_vec(&json!({
            "access_token": "mcp-live-saml-bearer-token-99",
            "token_type": "Bearer",
            "expires_in": 120,
            "resource": "https://mcp.example/mcp",
            "scope": "read"
        }))
        .unwrap();
        let stage2_now = now() + Duration::from_secs(1);

        run_exchange_async(async {
            let cx = Cx::current().expect("runtime Cx");
            // 1. Full 2-stage positive flow (local secrets): SAML -> IdP -> ID-JAG -> Resource AS -> BoundBearerCredential!
            let poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_token_body.clone(),
                )),
            ]);
            let (driver, _) = driver_with_poster(prof.clone(), std::sync::Arc::clone(&poster));
            let xml = sign_saml_assertion_xml("_saml_2stage_ok", "alice-corp");
            let grant = policy
                .admit_assertion_grant(&prof, &xml, Some("_authn_req_1"), &replay, now())
                .unwrap();

            let (stage1_outcome, obs1) = driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant,
                    &idp_secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .expect("Stage 1 SAML -> ID-JAG succeeds");
            assert_eq!(obs1.endpoint(), "https://idp.example/token");
            let EnterpriseResponseOutcome::Success {
                value: exchanged_jag,
                ..
            } = stage1_outcome
            else {
                panic!("expected Stage 1 Success");
            };

            let (stage2_outcome, obs2) = driver
                .exchange_saml_id_jag_for_access_token(
                    &cx,
                    exchanged_jag,
                    &saml_mappings,
                    snap_digest,
                    &resource_as_secret,
                    stage2_now,
                )
                .await
                .expect("Stage 2 ID-JAG -> MCP access token succeeds");
            assert_eq!(obs2.endpoint(), "https://as.example/token");
            assert_eq!(obs2.provenance().host, "as.example");
            let EnterpriseResponseOutcome::Success {
                value: bound_token, ..
            } = stage2_outcome
            else {
                panic!("expected Stage 2 Success");
            };
            assert_eq!(
                bound_token.saml_identity().branch(),
                EnterpriseAuthBranch::Saml
            );
            assert_eq!(
                bound_token.subject_binding().local_subject(),
                "local-account-alice-42"
            );
            assert_eq!(bound_token.response().resource(), "https://mcp.example/mcp");
            assert_eq!(
                bound_token.response().granted_scopes(),
                &["read".to_owned()]
            );

            // Convert into a live resource-bound BoundBearerCredential!
            let bearer = bound_token
                .into_bound_bearer_credential(Instant::now(), stage2_now + Duration::from_secs(1))
                .expect("Stage 2 SAML token must bind to exact HTTPS MCP resource");
            let expected_resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            assert_eq!(bearer.resource(), &expected_resource);

            let posts = poster.take_recorded();
            assert_eq!(posts.len(), 2);
            assert_eq!(posts[0].host, "idp.example");
            assert_eq!(posts[1].host, "as.example");
            assert!(
                posts[1]
                    .body
                    .contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer")
            );

            // 2. Planted negative: OIDC identity CANNOT resolve in SamlSubjectMappingTable!
            let oidc_jwt = sign_rs256_jwt(
                ID_JAG_PRIVATE_KEY_PKCS8,
                &json!({"alg": "RS256", "typ": "JWT", "kid": "oidc-key-1"}),
                &json!({
                    "iss": IDP_ISSUER,
                    "sub": "alice-corp",
                    "aud": "native-idp",
                    "nonce": "oidc-nonce-2",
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
                    nonce: "oidc-nonce-2",
                    access_token: None,
                    tenant: TenantExpectation::SingleTenant,
                    max_authentication_age: None,
                    time: JwtTimePolicy::oidc_default(),
                },
                now(),
            )
            .unwrap();
            let oidc_id = NormalizedEnterpriseIdentity::from_oidc(&verified_oidc);
            let verified_jag_for_check = fastmcp_protocol::jose::enterprise::verify_id_jag(
                &signed_id_jag,
                &id_jag_keys,
                &fastmcp_protocol::jose::enterprise::IdJagExpectations {
                    audience: "https://as.example",
                    client_id: "native-resource",
                    resource: "https://mcp.example/mcp",
                    require_resource: true,
                    idp_tenant: TenantExpectation::SingleTenant,
                    resource_tenant: ResourceTenantExpectation::SingleTenant,
                    time: JwtTimePolicy::id_jag_default(),
                },
                now(),
            )
            .unwrap();
            assert_eq!(
                saml_mappings
                    .resolve(&prof, &oidc_id, &verified_jag_for_check, snap_digest, now())
                    .unwrap_err(),
                EnterpriseIdentityError::TokenBindingMismatch
            );

            // 3. Planted negative: unmapped SAML subject refuses Stage 2 BEFORE any HTTP POST!
            let stage1_only_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                id_jag_body.clone(),
            ))]);
            let (unmapped_driver, _) =
                driver_with_poster(prof.clone(), std::sync::Arc::clone(&stage1_only_poster));
            let xml_bob = sign_saml_assertion_xml("_saml_2stage_unmapped", "bob-unmapped");
            let grant_bob = policy
                .admit_assertion_grant(&prof, &xml_bob, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let (s1_bob, _) = unmapped_driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant_bob,
                    &idp_secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success { value: bob_jag, .. } = s1_bob else {
                panic!("expected Stage 1 success");
            };
            let _ = stage1_only_poster.take_recorded();
            let err = unmapped_driver
                .exchange_saml_id_jag_for_access_token(
                    &cx,
                    bob_jag,
                    &saml_mappings,
                    snap_digest,
                    &resource_as_secret,
                    stage2_now,
                )
                .await
                .err()
                .expect("unmapped SAML subject must fail closed");
            assert_eq!(
                err,
                EnterpriseExchangeError::SubjectMappingRejected(
                    EnterpriseIdentityError::MappingUnavailable
                )
            );
            assert!(
                stage1_only_poster.take_recorded().is_empty(),
                "unmapped subject must refuse before any Resource-AS HTTP POST"
            );

            // 4. Positive + wrong-role negative for exchange_saml_id_jag_for_access_token_with_provider
            //    registered directly on saml_mappings.snapshot() (zero OIDC dependency!),
            //    plus EnterpriseHttpPolicy binding, revocation propagation, and cross-branch refusal!
            let oidc_mappings = subject_mappings(&prof);
            assert_ne!(
                saml_mappings.snapshot(),
                oidc_mappings.snapshot(),
                "SAML and OIDC snapshot keys must be domain-separated"
            );
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &prof,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "protected-idp-2stage",
            )
            .await;
            let (resource_as_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &prof,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "protected-ras-2stage",
            )
            .await;
            let prov_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_token_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_token_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_token_body.clone(),
                )),
            ]);
            let (prov_driver, _) =
                driver_with_poster(prof.clone(), std::sync::Arc::clone(&prov_poster));
            let xml_prov = sign_saml_assertion_xml("_saml_2stage_prov", "alice-corp");
            let grant_prov = policy
                .admit_assertion_grant(&prof, &xml_prov, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let (s1_prov, _) = prov_driver
                .exchange_saml_grant_for_id_jag_with_provider(
                    &cx,
                    grant_prov,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: prov_jag, ..
            } = s1_prov
            else {
                panic!("expected Stage 1 provider success");
            };
            let (s2_prov, _) = prov_driver
                .exchange_saml_id_jag_for_access_token_with_provider(
                    &cx,
                    prov_jag,
                    &saml_mappings,
                    snap_digest,
                    &resource_as_provider,
                    saml_mappings.snapshot(),
                    stage2_now,
                )
                .await
                .expect("Stage 2 protected provider SAML exchange must succeed");
            let EnterpriseResponseOutcome::Success {
                value: prov_token, ..
            } = s2_prov
            else {
                panic!("expected Stage 2 provider success");
            };
            assert_eq!(prov_poster.take_recorded().len(), 2);

            // Bind SAML token into EnterpriseHttpPolicy and prove revocation + enterprise declaration!
            let policy_meta_exp = Instant::now() + Duration::from_secs(600);
            let saml_http_policy = super::super::http::EnterpriseHttpPolicy::new(
                prof.clone(),
                saml_mappings.snapshot().clone(),
                policy_meta_exp,
                policy_meta_exp,
            )
            .expect("SAML EnterpriseHttpPolicy admission succeeds");
            let saml_http_cred = prov_token
                .into_http_credential(
                    &saml_http_policy,
                    Instant::now(),
                    stage2_now + Duration::from_secs(1),
                )
                .expect("SamlBoundAccessToken must bind to matching SAML EnterpriseHttpPolicy");
            assert!(saml_http_cred.requires_enterprise_declaration());
            assert!(!saml_http_cred.is_revoked());
            saml_http_policy.revoke();
            assert!(
                saml_http_cred.is_revoked(),
                "revoking EnterpriseHttpPolicy must immediately revoke SAML HTTP credential"
            );

            // Planted negative: OIDC EnterpriseHttpPolicy MUST refuse SamlBoundAccessToken!
            let oidc_http_policy = super::super::http::EnterpriseHttpPolicy::new(
                prof.clone(),
                oidc_mappings.snapshot().clone(),
                policy_meta_exp,
                policy_meta_exp,
            )
            .unwrap();
            let xml_cross = sign_saml_assertion_xml("_saml_2stage_cross_pol", "alice-corp");
            let grant_cross = policy
                .admit_assertion_grant(&prof, &xml_cross, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let (s1_cross, _) = prov_driver
                .exchange_saml_grant_for_id_jag_with_provider(
                    &cx,
                    grant_cross,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: cross_jag, ..
            } = s1_cross
            else {
                panic!("expected Stage 1 success");
            };
            let (s2_cross, _) = prov_driver
                .exchange_saml_id_jag_for_access_token_with_provider(
                    &cx,
                    cross_jag,
                    &saml_mappings,
                    snap_digest,
                    &resource_as_provider,
                    saml_mappings.snapshot(),
                    stage2_now,
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: cross_token, ..
            } = s2_cross
            else {
                panic!("expected Stage 2 success");
            };
            assert_eq!(
                cross_token
                    .into_http_credential(
                        &oidc_http_policy,
                        Instant::now(),
                        stage2_now + Duration::from_secs(1),
                    )
                    .unwrap_err(),
                super::super::http::EnterpriseHttpPolicyError::IdentitySnapshotMismatch
            );

            // Pass-2 regression checks:
            // (a) Changing review_expires_at must change SamlSubjectMappingTable::snapshot_digest.
            let altered_review_table = SamlSubjectMappingTable::from_trusted_mappings(
                &prof,
                "saml-map-snap-1",
                1,
                SamlTenantPolicy::SingleTenant,
                None,
                now() - Duration::from_secs(60),
                now() + Duration::from_secs(7200),
                vec![PreexistingSamlSubjectMapping {
                    saml_subject: "alice-corp".to_owned(),
                    id_jag_subject: "alice-corp".to_owned(),
                    resource_audience_subject: None,
                    local_subject: "local-account-alice-42".to_owned(),
                }],
                now(),
            )
            .unwrap();
            assert_ne!(
                altered_review_table.snapshot_digest(),
                snap_digest,
                "snapshot_digest must bind review_expires_at"
            );
            // (b) Advancing caller now_monotonic past expires_at_monotonic fails closed.
            let xml_exp = sign_saml_assertion_xml("_saml_2stage_exp_mono", "alice-corp");
            let grant_exp = policy
                .admit_assertion_grant(&prof, &xml_exp, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let (s1_exp, _) = prov_driver
                .exchange_saml_grant_for_id_jag_with_provider(
                    &cx,
                    grant_exp,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success { value: exp_jag, .. } = s1_exp else {
                panic!("expected Stage 1 success");
            };
            let (s2_exp, _) = prov_driver
                .exchange_saml_id_jag_for_access_token_with_provider(
                    &cx,
                    exp_jag,
                    &saml_mappings,
                    snap_digest,
                    &resource_as_provider,
                    saml_mappings.snapshot(),
                    stage2_now,
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: exp_token, ..
            } = s2_exp
            else {
                panic!("expected Stage 2 success");
            };
            let expired_mono = Instant::now() + Duration::from_secs(10_000);
            assert_eq!(
                exp_token
                    .into_bound_bearer_credential(expired_mono, stage2_now + Duration::from_secs(1))
                    .unwrap_err(),
                EnterpriseExchangeError::CredentialBindingFailed
            );

            // Wrong role (IdP provider passed to Stage 2 Resource-AS exchange) fails BEFORE POST!
            let wrong_role_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                id_jag_body,
            ))]);
            let (wr_driver, _) =
                driver_with_poster(prof.clone(), std::sync::Arc::clone(&wrong_role_poster));
            let xml_wr = sign_saml_assertion_xml("_saml_2stage_wr", "alice-corp");
            let grant_wr = policy
                .admit_assertion_grant(&prof, &xml_wr, Some("_authn_req_1"), &replay, now())
                .unwrap();
            let (s1_wr, _) = wr_driver
                .exchange_saml_grant_for_id_jag(
                    &cx,
                    grant_wr,
                    &idp_secret,
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .unwrap();
            let EnterpriseResponseOutcome::Success { value: wr_jag, .. } = s1_wr else {
                panic!("expected Stage 1 success");
            };
            let _ = wrong_role_poster.take_recorded();
            let wr_err = wr_driver
                .exchange_saml_id_jag_for_access_token_with_provider(
                    &cx,
                    wr_jag,
                    &saml_mappings,
                    snap_digest,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    stage2_now,
                )
                .await
                .err()
                .expect("IdP credential provider must not redeem Stage 2 at Resource AS");
            assert!(matches!(
                wr_err,
                EnterpriseExchangeError::CredentialRejected(_)
            ));
            assert!(wrong_role_poster.take_recorded().is_empty());
        });
    }

    #[test]
    fn authorize_http_saml_with_provider_completes_reserved_exchange_and_enforces_planted_negatives()
     {
        use super::super::credentials::EnterpriseCredentialRole;
        use super::super::credentials::tests::CredentialStoreFixture;
        use super::super::http::EnterpriseHttpPolicy;
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::replay::IdentityAssertionFlowEvidence;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            profile_for_http_resource, protected_exchange_provider, run_exchange_async,
            subject_mappings,
        };
        use super::super::response::{
            EnterpriseAuthorizationStage, EnterpriseHttpSamlAuthorization,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            let profile = profile_for_http_resource(
                &["read"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                30,
            );
            let policy = saml_policy(&saml_metadata_xml());
            let saml_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let id_jag_keys = id_jag_keys_for_profile(&profile);
            let metadata_deadline = Instant::now() + Duration::from_mins(1);
            let http_policy = EnterpriseHttpPolicy::new(
                profile.clone(),
                saml_mappings.snapshot().clone(),
                metadata_deadline,
                metadata_deadline,
            )
            .unwrap();
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _idp_rev) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "reserved-saml-idp-provider-secret",
            )
            .await;
            let (ras_provider, ras_rev) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "reserved-saml-ras-provider-secret",
            )
            .await;
            let replay_fixture = ExchangeReplayFixture::new(&cx);
            let mut access_body = saml_access_body();
            access_body["resource"] = json!(resource.as_str());
            let id_jag_bytes = saml_id_jag_body_for_resource(resource.as_str());
            let access_bytes = serde_json::to_vec(&access_body).unwrap();

            // 1. Positive: composed `authorize_http_saml_with_provider` reserves
            //    the SAML assertion durably, performs both protected exchanges,
            //    and emits a policy-bound `BoundBearerCredential`.
            let poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_bytes.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_bytes.clone(),
                )),
            ]);
            let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
            let xml_ok = sign_saml_assertion_xml("_saml_auth_http_ok_1", "alice-corp");
            let grant_ok = policy
                .admit_assertion_grant(
                    &profile,
                    &xml_ok,
                    Some("_authn_req_1"),
                    &SamlAssertionReplayGuard::new(64).unwrap(),
                    now(),
                )
                .unwrap();
            let flow_ok = IdentityAssertionFlowEvidence::new([81; 32], [82; 32]).unwrap();
            let auth_result = driver
                .authorize_http_saml_with_provider(
                    &cx,
                    grant_ok,
                    flow_ok,
                    EnterpriseHttpSamlAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        replay: replay_fixture.owner(),
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now(),
                )
                .await
                .expect("composed authorize_http_saml_with_provider must succeed");
            assert_eq!(auth_result.stage, EnterpriseAuthorizationStage::AccessToken);
            let EnterpriseResponseOutcome::Success {
                value: credential, ..
            } = auth_result.outcome
            else {
                panic!(
                    "expected Success BoundBearerCredential from authorize_http_saml_with_provider"
                );
            };
            assert_eq!(credential.resource().as_str(), resource.as_str());
            assert!(!credential.is_revoked());
            assert_eq!(poster.take_recorded().len(), 2);
            assert_eq!(replay_fixture.reserved_aliases(), 2);

            // 2. Positive: direct two-stage reserved `_with_provider` methods.
            let two_stage_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_bytes.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_bytes.clone(),
                )),
            ]);
            let (two_stage_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&two_stage_poster));
            let reserved_2 = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_reserved_prov_2",
            )
            .await
            .unwrap();
            let (s1_out, _) = two_stage_driver
                .exchange_reserved_saml_grant_for_id_jag_with_provider(
                    &cx,
                    reserved_2,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    now(),
                )
                .await
                .expect("reserved Stage 1 with provider must succeed");
            let EnterpriseResponseOutcome::Success {
                value: reserved_jag,
                ..
            } = s1_out
            else {
                panic!("expected reserved Stage 1 Success");
            };
            let (s2_out, _) = two_stage_driver
                .exchange_reserved_saml_id_jag_for_access_token_with_provider(
                    &cx,
                    reserved_jag,
                    &saml_mappings,
                    saml_mappings.snapshot(),
                    &ras_provider,
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("reserved Stage 2 with provider must succeed");
            let EnterpriseResponseOutcome::Success { value: bound, .. } = s2_out else {
                panic!("expected reserved Stage 2 Success");
            };
            assert_eq!(bound.response().resource(), resource.as_str());
            assert_eq!(two_stage_poster.take_recorded().len(), 2);
            assert_eq!(replay_fixture.reserved_aliases(), 4);

            // 3. Planted negative (RH-5): Replaying the already-reserved SAML
            //    assertion through `authorize_http_saml_with_provider` fails
            //    closed at replay with zero HTTP dispatches and unchanged aliases.
            let replay_poster = ScriptedExchangePoster::new(vec![]);
            let (replay_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&replay_poster));
            let grant_replay = policy
                .admit_assertion_grant(
                    &profile,
                    &xml_ok,
                    Some("_authn_req_1"),
                    &SamlAssertionReplayGuard::new(64).unwrap(),
                    now(),
                )
                .unwrap();
            let replay_err = replay_driver
                .authorize_http_saml_with_provider(
                    &cx,
                    grant_replay,
                    IdentityAssertionFlowEvidence::new([83; 32], [84; 32]).unwrap(),
                    EnterpriseHttpSamlAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        replay: replay_fixture.owner(),
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now(),
                )
                .await
                .err()
                .expect("replayed SAML assertion must be refused");
            assert!(matches!(
                replay_err,
                EnterpriseExchangeError::ReplayRejected(_)
            ));
            assert!(replay_poster.take_recorded().is_empty());
            assert_eq!(replay_fixture.reserved_aliases(), 4);

            // 4. Planted negative (RH-5): Substituting an OIDC identity snapshot
            //    into the HTTP policy fails closed BEFORE replay reservation or
            //    any HTTP dispatch (zero network posts, unchanged replay store).
            let oidc_mappings = subject_mappings(&profile);
            let oidc_policy = EnterpriseHttpPolicy::new(
                profile.clone(),
                oidc_mappings.snapshot().clone(),
                metadata_deadline,
                metadata_deadline,
            )
            .unwrap();
            let cross_poster = ScriptedExchangePoster::new(vec![]);
            let (cross_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&cross_poster));
            let xml_cross = sign_saml_assertion_xml("_saml_auth_http_cross_1", "alice-corp");
            let grant_cross = policy
                .admit_assertion_grant(
                    &profile,
                    &xml_cross,
                    Some("_authn_req_1"),
                    &SamlAssertionReplayGuard::new(64).unwrap(),
                    now(),
                )
                .unwrap();
            let cross_err = cross_driver
                .authorize_http_saml_with_provider(
                    &cx,
                    grant_cross,
                    IdentityAssertionFlowEvidence::new([85; 32], [86; 32]).unwrap(),
                    EnterpriseHttpSamlAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        replay: replay_fixture.owner(),
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &oidc_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now(),
                )
                .await
                .err()
                .expect("OIDC policy snapshot mismatch must fail closed");
            assert!(matches!(
                cross_err,
                EnterpriseExchangeError::AuthorizationPolicyRejected(_)
            ));
            assert!(cross_poster.take_recorded().is_empty());
            assert_eq!(
                replay_fixture.reserved_aliases(),
                4,
                "failed policy admission must not write replay aliases"
            );

            // 5. Planted negative (RH-5): Rotating the Resource-AS credential
            //    provider revokes its previous generation, and revoking either
            //    provider fails closed BEFORE replay reservation or HTTP dispatch.
            {
                use super::super::credentials::EnterpriseCredentialBinding;

                let ras_binding = EnterpriseCredentialBinding::new(
                    profile.clone(),
                    saml_mappings.snapshot().clone(),
                    EnterpriseCredentialRole::ResourceAuthorizationServer,
                )
                .unwrap();
                let next_record = ras_binding
                    .encode_record(
                        EnterpriseClientSecret::try_new("rotated-saml-ras-secret-v2").unwrap(),
                        2,
                    )
                    .unwrap();
                let next_rev = cred_fixture
                    .store()
                    .replace(
                        &cx,
                        &ras_rev,
                        next_record,
                        cx.now().saturating_add_nanos(5_000_000_000),
                    )
                    .await
                    .unwrap();
                let pre_rotate_selection = ras_provider
                    .select(
                        &profile,
                        saml_mappings.snapshot(),
                        EnterpriseCredentialRole::ResourceAuthorizationServer,
                    )
                    .unwrap();
                ras_provider
                    .rotate(
                        &ras_rev,
                        next_rev,
                        2,
                        Instant::now() + Duration::from_secs(60),
                    )
                    .unwrap();
                assert!(
                    pre_rotate_selection.check().is_err(),
                    "rotating Resource-AS provider must invalidate any in-flight selection"
                );
            }

            ras_provider.revoke();
            let rev_poster = ScriptedExchangePoster::new(vec![]);
            let (rev_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&rev_poster));
            let xml_rev = sign_saml_assertion_xml("_saml_auth_http_rev_1", "alice-corp");
            let grant_rev = policy
                .admit_assertion_grant(
                    &profile,
                    &xml_rev,
                    Some("_authn_req_1"),
                    &SamlAssertionReplayGuard::new(64).unwrap(),
                    now(),
                )
                .unwrap();
            let rev_err = rev_driver
                .authorize_http_saml_with_provider(
                    &cx,
                    grant_rev,
                    IdentityAssertionFlowEvidence::new([87; 32], [88; 32]).unwrap(),
                    EnterpriseHttpSamlAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        replay: replay_fixture.owner(),
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now(),
                )
                .await
                .err()
                .expect("revoked Resource-AS credential provider must fail closed");
            assert!(matches!(
                rev_err,
                EnterpriseExchangeError::CredentialRejected(_)
            ));
            assert!(rev_poster.take_recorded().is_empty());
            assert_eq!(
                replay_fixture.reserved_aliases(),
                4,
                "revoked credential pre-check must not burn replay aliases"
            );
            idp_provider.revoke();
        });
    }

    #[test]
    fn saml_section_06_refresh_token_hop_enforces_custody_rotation_revocation_and_negatives() {
        use super::super::credentials::EnterpriseCredentialRole;
        use super::super::credentials::tests::CredentialStoreFixture;
        use super::super::http::EnterpriseHttpPolicy;
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            profile_for_http_resource, protected_exchange_provider, run_exchange_async,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            let profile = profile_for_http_resource(
                &["read"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                30,
            );
            let policy = saml_policy(&saml_metadata_xml());
            let saml_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let id_jag_keys = id_jag_keys_for_profile(&profile);
            let metadata_deadline = Instant::now() + Duration::from_mins(1);
            let http_policy = EnterpriseHttpPolicy::new(
                profile.clone(),
                saml_mappings.snapshot().clone(),
                metadata_deadline,
                metadata_deadline,
            )
            .unwrap();
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "saml-s06-idp-secret",
            )
            .await;
            let (ras_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "saml-s06-ras-secret",
            )
            .await;
            let replay_fixture = ExchangeReplayFixture::new(&cx);

            let refresh_body_gen1 = serde_json::to_vec(&json!({
                "access_token": "saml-refresh-gen1-secret-value",
                "issued_token_type": REFRESH_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 1800,
                "scope": "read"
            }))
            .unwrap();
            let mut id_jag_val_gen1: serde_json::Value =
                serde_json::from_slice(&saml_id_jag_body_for_resource(resource.as_str())).unwrap();
            id_jag_val_gen1["refresh_token"] = json!("saml-refresh-gen2-rotated-value");
            let id_jag_bytes_with_rot1 = serde_json::to_vec(&id_jag_val_gen1).unwrap();

            let mut id_jag_val_gen2: serde_json::Value =
                serde_json::from_slice(&saml_id_jag_body_for_resource(resource.as_str())).unwrap();
            id_jag_val_gen2["refresh_token"] = json!("saml-refresh-gen3-rotated-value");
            let id_jag_bytes_with_rot2 = serde_json::to_vec(&id_jag_val_gen2).unwrap();

            let mut access_body = saml_access_body();
            access_body["resource"] = json!(resource.as_str());
            let access_bytes = serde_json::to_vec(&access_body).unwrap();

            // 1. Positive: full §0.6 chain SAML -> refresh_token (gen1) -> rotated
            //    refresh_token (gen2) + ID-JAG -> Stage 2 access token -> BoundBearerCredential,
            //    followed by a second rotation gen2 -> gen3.
            let poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_bytes_with_rot1.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_bytes.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_bytes_with_rot2.clone(),
                )),
            ]);
            let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
            let reserved =
                reserve_test_saml(&cx, &replay_fixture, &profile, &policy, "_saml_s06_ok_1")
                    .await
                    .unwrap();
            let (stage1a, _) = driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    2,
                    now(),
                )
                .await
                .expect("Stage 1a SAML -> refresh_token must succeed");
            let EnterpriseResponseOutcome::Success {
                value: refresh_gen1,
                ..
            } = stage1a
            else {
                panic!("expected Success refresh token custody from Stage 1a");
            };
            assert_eq!(refresh_gen1.generation(), 1);
            assert_eq!(refresh_gen1.remaining_rotations(), 2);
            assert_eq!(refresh_gen1.granted_scopes(), &["read".to_owned()]);
            // A 1800s IdP expires_in must never widen the 300s SAML assertion bound.
            assert!(
                refresh_gen1.expires_at() <= now() + Duration::from_secs(300),
                "refresh token expiry must stay clamped to original SAML assertion bound"
            );
            // Debug redaction: zero raw refresh-token secret bytes exposed.
            let debug_text = format!("{refresh_gen1:?}");
            assert!(!debug_text.contains("saml-refresh-gen1-secret-value"));
            let family_handle = refresh_gen1.revocation_handle();
            assert!(!family_handle.is_revoked());

            let (stage1b_1, _) = driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    refresh_gen1,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("Stage 1b refresh_token -> ID-JAG must succeed");
            let EnterpriseResponseOutcome::Success {
                value: refreshed_1, ..
            } = stage1b_1
            else {
                panic!("expected Success ID-JAG + rotated refresh token from Stage 1b");
            };
            let (id_jag_1, rotated_gen2) = refreshed_1.into_parts();
            let refresh_gen2 = rotated_gen2.expect("expected rotated gen-2 refresh token");
            assert_eq!(refresh_gen2.generation(), 2);
            assert_eq!(refresh_gen2.remaining_rotations(), 1);

            let (stage2, _) = driver
                .exchange_reserved_saml_id_jag_for_access_token_with_provider(
                    &cx,
                    id_jag_1,
                    &saml_mappings,
                    saml_mappings.snapshot(),
                    &ras_provider,
                    now() + Duration::from_secs(2),
                )
                .await
                .expect("Stage 2 ID-JAG -> access token must succeed");
            let EnterpriseResponseOutcome::Success {
                value: bound_access,
                ..
            } = stage2
            else {
                panic!("expected Success bound access token from Stage 2");
            };
            let bearer = bound_access
                .into_http_credential(&http_policy, Instant::now(), now() + Duration::from_secs(2))
                .expect("§0.6 SAML token must bind to EnterpriseHttpPolicy");
            assert_eq!(bearer.resource().as_str(), resource.as_str());

            // Second rotation gen2 -> gen3 succeeds while within max_rotations=2.
            let (stage1b_2, _) = driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    refresh_gen2,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    now() + Duration::from_secs(3),
                )
                .await
                .expect("second rotation within max_rotations=2 must succeed");
            let EnterpriseResponseOutcome::Success {
                value: refreshed_2, ..
            } = stage1b_2
            else {
                panic!("expected Success on second rotation");
            };
            let (_id_jag_2, rotated_gen3) = refreshed_2.into_parts();
            let refresh_gen3 = rotated_gen3.expect("expected rotated gen-3 refresh token");
            assert_eq!(refresh_gen3.generation(), 3);
            assert_eq!(refresh_gen3.remaining_rotations(), 0);

            // Inspect wire forms sent on Stage 1a and Stage 1b.
            let recorded = poster.take_recorded();
            assert_eq!(recorded.len(), 4);
            let form_1a = recorded[0].body.as_str();
            assert!(
                form_1a.contains(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
                )
            );
            assert!(
                form_1a.contains(
                    "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Asaml2"
                )
            );
            assert!(form_1a.contains(
                "requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Arefresh_token"
            ));
            let form_1b = recorded[1].body.as_str();
            assert!(form_1b.contains(
                "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Arefresh_token"
            ));
            assert!(form_1b.contains(
                "requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid-jag"
            ));
            assert!(form_1b.contains("subject_token=saml-refresh-gen1-secret-value"));

            // 2. Planted negative (RH-5): Family revocation handle invalidates rotated
            //    gen-3 descendant BEFORE HTTP dispatch (zero network traffic).
            family_handle.revoke();
            assert!(refresh_gen3.is_revoked());
            let rev_poster = ScriptedExchangePoster::new(vec![]);
            let (rev_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&rev_poster));
            let rev_err = rev_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    refresh_gen3,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    now() + Duration::from_secs(4),
                )
                .await
                .err()
                .expect("revoked family handle must refuse rotated descendant");
            assert_eq!(rev_err, EnterpriseExchangeError::ReservationRejected);
            assert!(rev_poster.take_recorded().is_empty());

            // 3. Planted negative (RH-5): IdP echoing unchanged refresh_token (non-rotation
            //    replay) MUST fail closed!
            let mut static_replay_jag: serde_json::Value =
                serde_json::from_slice(&saml_id_jag_body_for_resource(resource.as_str())).unwrap();
            static_replay_jag["refresh_token"] = json!("saml-refresh-gen1-secret-value");
            let replay_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    serde_json::to_vec(&static_replay_jag).unwrap(),
                )),
            ]);
            let (replay_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&replay_poster));
            let reserved_replay = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_nonrot_1",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: nonrot_custody,
                ..
            } = replay_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved_replay,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    4,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected initial refresh token");
            };
            let nonrot_family = nonrot_custody.revocation_handle();
            assert!(!nonrot_family.is_revoked());
            let nonrot_err = replay_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    nonrot_custody,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("non-rotating echoed refresh_token must fail closed");
            assert_eq!(
                nonrot_err,
                EnterpriseExchangeError::ResponseRejected(
                    EnterpriseResponseError::PolicyBindingMismatch
                )
            );
            assert!(
                nonrot_family.is_revoked(),
                "detected refresh-token reuse must irreversibly revoke the family handle"
            );

            // 4. Planted negative (RH-5): Rotation ceiling exhaustion (`max_rotations=0`
            //    refuses any rotated refresh_token returned by the IdP).
            let cap_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    id_jag_bytes_with_rot1.clone(),
                )),
            ]);
            let (cap_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&cap_poster));
            let reserved_cap = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_rotcap_1",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: zero_rot_custody,
                ..
            } = cap_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved_cap,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    0,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected zero-rotation custody");
            };
            let cap_err = cap_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    zero_rot_custody,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("rotation past max_rotations=0 must fail closed");
            assert_eq!(
                cap_err,
                EnterpriseExchangeError::ResponseRejected(
                    EnterpriseResponseError::PolicyBindingMismatch
                )
            );

            // 5. Planted negative (RH-5): Wrong issued_token_type / Bearer token_type on
            //    Stage 1a MUST be rejected by wire admission!
            let bad_type_body = serde_json::to_vec(&json!({
                "access_token": "not-a-refresh-token",
                "issued_token_type": ID_JAG_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 600,
                "scope": "read"
            }))
            .unwrap();
            let bad_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                bad_type_body,
            ))]);
            let (bad_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&bad_poster));
            let reserved_bad = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_badtype_1",
            )
            .await
            .unwrap();
            let bad_err = bad_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved_bad,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    2,
                    now(),
                )
                .await
                .err()
                .expect("wrong issued_token_type on Stage 1a must fail closed");
            assert_eq!(
                bad_err,
                EnterpriseExchangeError::ResponseRejected(EnterpriseResponseError::InvalidResponse)
            );

            // 6. Planted negative (RH-5): Scope expansion on Stage 1b fails closed before
            //    credential acquisition or network dispatch.
            let scope_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                refresh_body_gen1.clone(),
            ))]);
            let (scope_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&scope_poster));
            let reserved_scope =
                reserve_test_saml(&cx, &replay_fixture, &profile, &policy, "_saml_s06_scope_1")
                    .await
                    .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: scope_custody,
                ..
            } = scope_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved_scope,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_secs(3600),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody");
            };
            let expanded = RequestedEnterpriseScopeSet::from_literals(vec![
                "read".to_owned(),
                "admin".to_owned(),
            ])
            .unwrap();
            let scope_err = scope_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    scope_custody,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    Some(&expanded),
                    Duration::from_secs(3600),
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("scope expansion on Stage 1b must fail closed");
            assert_eq!(scope_err, EnterpriseExchangeError::InvalidPolicy);
            assert_eq!(
                scope_poster.take_recorded().len(),
                1,
                "rejected scope expansion must not dispatch Stage 1b POST"
            );

            idp_provider.revoke();
            ras_provider.revoke();
        });
    }

    #[test]
    fn saml_section_06_refresh_token_enforces_scope_narrowing_boundary_reuse_invalid_grant_and_expiry_clamping()
     {
        use super::super::credentials::EnterpriseCredentialRole;
        use super::super::credentials::tests::CredentialStoreFixture;
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            profile_for_http_resource, protected_exchange_provider, run_exchange_async,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource = CanonicalHttpUrl::parse("https://mcp.example/mcp").unwrap();
            let profile = profile_for_http_resource(
                &["read"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                30,
            );
            let policy = saml_policy(&saml_metadata_xml());
            let saml_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let id_jag_keys = id_jag_keys_for_profile(&profile);
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "saml-s06-idp-secret",
            )
            .await;
            let replay_fixture = ExchangeReplayFixture::new(&cx);
            let refresh_body_gen1 = serde_json::to_vec(&json!({
                "access_token": "saml-refresh-gen1-secret-value",
                "issued_token_type": REFRESH_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 1800,
                "scope": "read"
            }))
            .unwrap();
            let mut static_replay_jag: serde_json::Value =
                serde_json::from_slice(&saml_id_jag_body_for_resource(resource.as_str())).unwrap();
            static_replay_jag["refresh_token"] = json!("saml-refresh-gen1-secret-value");

            // 7. Planted negative (RH-5): Sub-second refresh lifetime ceiling is refused
            //    before credential acquisition or dispatch.
            let subsec_poster = ScriptedExchangePoster::new(vec![]);
            let (subsec_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&subsec_poster));
            let reserved_subsec = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_subsec_1",
            )
            .await
            .unwrap();
            let subsec_err = subsec_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved_subsec,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_millis(500),
                    2,
                    now(),
                )
                .await
                .err()
                .expect("sub-second refresh lifetime must be rejected");
            assert_eq!(subsec_err, EnterpriseExchangeError::InvalidConfiguration);
            assert!(subsec_poster.take_recorded().is_empty());

            // 8. Narrowed Stage-1b scope validation: when profile requests ["read", "write"]
            //    and Stage 1a narrows to ["read"], a Stage 1b ID-JAG that omits `scope`
            //    inherits ["read"] cleanly, whereas a Stage 1b ID-JAG attempting to widen
            //    back to ["read", "write"] fails closed with ScopeRejected.
            let wide_profile = profile_for_http_resource(
                &["read", "write"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                31,
            );
            let wide_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &wide_profile,
                &policy,
                saml_subject_configuration(&wide_profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let wide_id_jag_keys = id_jag_keys_for_profile(&wide_profile);
            let (wide_idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &wide_profile,
                wide_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "saml-s06-wide-idp-secret",
            )
            .await;
            let omitted_scope_assertion = sign_rs256_jwt(
                ID_JAG_PRIVATE_KEY_PKCS8,
                &json!({"alg":"RS256","typ":"oauth-id-jag+jwt","kid":"id-jag-key-1"}),
                &json!({
                    "iss":IDP_ISSUER,"sub":"alice-resource-sub","aud":"https://as.example",
                    "client_id":"native-resource","jti":"narrow-omitted-jag",
                    "iat":NOW_SECS-10,"exp":NOW_SECS+180,"resource":resource.as_str(),
                    "scope":"read"
                }),
            );
            let omitted_scope_jag_body = serde_json::to_vec(&json!({
                "access_token": omitted_scope_assertion,
                "issued_token_type": ID_JAG_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 180
            }))
            .unwrap();
            let widened_scope_assertion = sign_rs256_jwt(
                ID_JAG_PRIVATE_KEY_PKCS8,
                &json!({"alg":"RS256","typ":"oauth-id-jag+jwt","kid":"id-jag-key-1"}),
                &json!({
                    "iss":IDP_ISSUER,"sub":"alice-resource-sub","aud":"https://as.example",
                    "client_id":"native-resource","jti":"widened-jag",
                    "iat":NOW_SECS-10,"exp":NOW_SECS+180,"resource":resource.as_str(),
                    "scope":"read write"
                }),
            );
            let widened_scope_jag_body = serde_json::to_vec(&json!({
                "access_token": widened_scope_assertion,
                "issued_token_type": ID_JAG_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 180,
                "scope": "read write"
            }))
            .unwrap();
            let narrowed_refresh_body = serde_json::to_vec(&json!({
                "access_token": "saml-narrow-refresh-1",
                "issued_token_type": REFRESH_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 300,
                "scope": "read"
            }))
            .unwrap();
            let narrow_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    narrowed_refresh_body.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    omitted_scope_jag_body,
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    narrowed_refresh_body,
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    widened_scope_jag_body,
                )),
            ]);
            let (narrow_driver, _) =
                driver_with_poster(wide_profile.clone(), Arc::clone(&narrow_poster));
            let res_ok = reserve_test_saml(
                &cx,
                &replay_fixture,
                &wide_profile,
                &policy,
                "_saml_s06_narrow_ok",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: narrow_custody_ok,
                ..
            } = narrow_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_ok,
                    &wide_idp_provider,
                    wide_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected narrowed refresh custody");
            };
            assert_eq!(narrow_custody_ok.granted_scopes(), &["read".to_owned()]);
            let EnterpriseResponseOutcome::Success {
                value: narrow_jag_ok,
                ..
            } = narrow_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    narrow_custody_ok,
                    &wide_idp_provider,
                    wide_mappings.snapshot(),
                    &wide_id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("omitted-scope ID-JAG must inherit narrowed Stage-1a scope")
                .0
            else {
                panic!("expected narrowed ID-JAG success");
            };
            assert_eq!(
                narrow_jag_ok.id_jag().granted_scopes(),
                &["read".to_owned()]
            );
            assert_eq!(
                narrow_jag_ok
                    .id_jag()
                    .response()
                    .id_jag()
                    .requested_scopes(),
                &["read".to_owned()]
            );
            let res_widen = reserve_test_saml(
                &cx,
                &replay_fixture,
                &wide_profile,
                &policy,
                "_saml_s06_narrow_widen",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: narrow_custody_bad,
                ..
            } = narrow_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_widen,
                    &wide_idp_provider,
                    wide_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected second narrowed refresh custody");
            };
            let widen_err = narrow_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    narrow_custody_bad,
                    &wide_idp_provider,
                    wide_mappings.snapshot(),
                    &wide_id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("Stage-1b ID-JAG widening beyond narrowed refresh grant must fail closed");
            assert_eq!(
                widen_err,
                EnterpriseExchangeError::ResponseRejected(EnterpriseResponseError::ScopeRejected)
            );
            wide_idp_provider.revoke();

            // 9. Planted negative (RH-5): Boundary-generation refresh-token replay
            //    (`max_rotations=0` + IdP echoing the same token) still triggers
            //    reuse detection and irreversible family revocation rather than
            //    masking compromise behind rotation-cap exhaustion.
            let boundary_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    serde_json::to_vec(&static_replay_jag).unwrap(),
                )),
            ]);
            let (boundary_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&boundary_poster));
            let res_boundary = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_boundary_reuse",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: boundary_custody,
                ..
            } = boundary_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_boundary,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    0,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected zero-rotation custody for boundary reuse test");
            };
            let boundary_family = boundary_custody.revocation_handle();
            assert!(!boundary_family.is_revoked());
            let boundary_err = boundary_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    boundary_custody,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("echoed refresh token at max_rotations=0 must fail closed");
            assert_eq!(
                boundary_err,
                EnterpriseExchangeError::ResponseRejected(
                    EnterpriseResponseError::PolicyBindingMismatch
                )
            );
            assert!(
                boundary_family.is_revoked(),
                "reuse at rotation ceiling must still irreversibly revoke the family handle"
            );

            // 10. Planted negative (RH-5): HTTP 400 `invalid_grant` denial on Stage 1b
            //     returns `Denied { InvalidGrant }` AND revokes the family handle.
            let mut invalid_grant_resp = ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                serde_json::to_vec(&json!({"error": "invalid_grant"})).unwrap(),
            );
            invalid_grant_resp.status = 400;
            let ig_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1,
                )),
                Ok(invalid_grant_resp),
            ]);
            let (ig_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&ig_poster));
            let res_ig = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_invalid_grant",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: ig_custody, ..
            } = ig_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_ig,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for invalid_grant test");
            };
            let ig_family = ig_custody.revocation_handle();
            assert!(!ig_family.is_revoked());
            let (ig_outcome, _) = ig_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    ig_custody,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("HTTP 400 invalid_grant must return typed Denied outcome");
            let EnterpriseResponseOutcome::Denied { denial, .. } = ig_outcome else {
                panic!("expected Denied outcome for HTTP 400 invalid_grant");
            };
            assert_eq!(
                denial.code(),
                super::super::response::EnterpriseOAuthErrorCode::InvalidGrant
            );
            assert!(
                ig_family.is_revoked(),
                "invalid_grant denial on Stage 1b must irreversibly revoke the family handle"
            );

            // 11. Stage-1b ID-JAG expiry clamping: a 60s Stage-1a refresh token strictly
            //     bounds the downstream ReservedSamlExchangedIdJag effective expiry even
            //     when the Stage-1b ID-JAG advertises a longer 180s lifetime.
            let short_refresh_body = serde_json::to_vec(&json!({
                "access_token": "saml-short-refresh-1",
                "issued_token_type": REFRESH_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 60,
                "scope": "read"
            }))
            .unwrap();
            let short_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    short_refresh_body,
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    saml_id_jag_body_for_resource(resource.as_str()),
                )),
            ]);
            let (short_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&short_poster));
            let res_short = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_short_clamp",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: short_custody,
                ..
            } = short_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_short,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected short refresh custody");
            };
            let short_refresh_exp = short_custody.expires_at();
            assert!(
                short_refresh_exp >= now() + Duration::from_mins(1)
                    && short_refresh_exp < now() + Duration::from_mins(2),
                "short refresh custody expiry must reflect 60s expires_in (+ small elapsed wall drift)"
            );
            let EnterpriseResponseOutcome::Success {
                value: short_refreshed,
                ..
            } = short_driver
                .exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    short_custody,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected short-clamped ID-JAG");
            };
            assert_eq!(
                short_refreshed.id_jag().effective_expires_at(),
                short_refresh_exp,
                "Stage-1b ReservedSamlExchangedIdJag expiry must stay clamped to the 60s refresh bound, not the 180s ID-JAG lifetime"
            );

            idp_provider.revoke();
        });
    }

    #[test]
    fn authorize_http_saml_with_provider_delivers_live_loopback_https_mcp_requests_and_enforces_revocation()
     {
        use super::super::credentials::EnterpriseCredentialRole;
        use super::super::credentials::tests::CredentialStoreFixture;
        use super::super::http::EnterpriseHttpPolicy;
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::replay::IdentityAssertionFlowEvidence;
        use super::super::replay::tests::ExchangeReplayFixture;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            profile_for_http_resource, protected_exchange_provider,
        };
        use super::super::response::{
            EnterpriseAuthorizationStage, EnterpriseHttpSamlAuthorization,
        };
        use crate::{ClientBuilder, ClientProtocolPlan};
        use asupersync::io::{AsyncReadExt, AsyncWriteExt};
        use asupersync::net::TcpListener;
        use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
        use asupersync::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder};
        use fastmcp_protocol::protocol_policy::ProtocolPolicy;
        use fastmcp_protocol::{CoreResult, FINAL_PROTOCOL_VERSION, FinalCoreResult};
        use std::future::poll_fn;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        use std::task::Poll;

        // TEST ONLY self-signed root + leaf valid for 127.0.0.1 / localhost (2020-2049).
        const TEST_ROOT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
        const TEST_LEAF_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
        const TEST_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";

        let runtime = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .blocking_threads(0, 4)
            .build()
            .unwrap();

        runtime.block_on(async {
            let cx = asupersync::Cx::current().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = TlsAcceptorBuilder::new(
                CertificateChain::from_pem(TEST_LEAF_PEM).unwrap(),
                PrivateKey::from_pem(TEST_KEY_PEM).unwrap(),
            )
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .unwrap();
            let root = Certificate::from_pem(TEST_ROOT_PEM).unwrap().remove(0);

            let resource = CanonicalHttpUrl::parse(&format!("https://{addr}/mcp")).unwrap();
            let profile = profile_for_http_resource(
                &["read"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                30,
            );
            let policy = saml_policy(&saml_metadata_xml());
            let saml_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let id_jag_keys = id_jag_keys_for_profile(&profile);
            let metadata_deadline = Instant::now() + Duration::from_mins(1);
            let http_policy = EnterpriseHttpPolicy::new(
                profile.clone(),
                saml_mappings.snapshot().clone(),
                metadata_deadline,
                metadata_deadline,
            )
            .unwrap();
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "saml-live-tls-idp-secret",
            )
            .await;
            let (ras_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "saml-live-tls-ras-secret",
            )
            .await;
            let replay_fixture = ExchangeReplayFixture::new(&cx);

            let mut access_body = saml_access_body();
            access_body["resource"] = json!(resource.as_str());
            let id_jag_bytes = saml_id_jag_body_for_resource(resource.as_str());
            let access_bytes = serde_json::to_vec(&access_body).unwrap();
            let poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response("idp.example", "test-root-rev-1", id_jag_bytes)),
                Ok(ok_exchange_response("as.example", "test-root-rev-1", access_bytes)),
            ]);
            let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
            let xml_ok = sign_saml_assertion_xml("_saml_live_tls_1", "alice-corp");
            let grant = policy
                .admit_assertion_grant(
                    &profile,
                    &xml_ok,
                    Some("_authn_req_1"),
                    &SamlAssertionReplayGuard::new(64).unwrap(),
                    now(),
                )
                .unwrap();
            let auth = driver
                .authorize_http_saml_with_provider(
                    &cx,
                    grant,
                    IdentityAssertionFlowEvidence::new([91; 32], [92; 32]).unwrap(),
                    EnterpriseHttpSamlAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        replay: replay_fixture.owner(),
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now(),
                )
                .await
                .expect("authorize_http_saml_with_provider must succeed");
            assert_eq!(auth.stage, EnterpriseAuthorizationStage::AccessToken);
            let EnterpriseResponseOutcome::Success {
                value: credential, ..
            } = auth.outcome
            else {
                panic!("expected BoundBearerCredential");
            };

            let mcp_posts = Arc::new(AtomicUsize::new(0));
            let serve_two_tls_requests = async {
                for expected_method in ["server/discover", "tools/call"] {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut tls = acceptor.accept(socket).await.unwrap();
                    let mut bytes = Vec::new();
                    let mut buf = [0u8; 2048];
                    let end = loop {
                        let n = tls.read(&mut buf).await.unwrap();
                        assert!(n > 0 && bytes.len() + n <= 32 * 1024);
                        bytes.extend_from_slice(&buf[..n]);
                        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = std::str::from_utf8(&bytes[..end]).unwrap().to_owned();
                    assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
                    let headers: BTreeMap<String, String> = head
                        .lines()
                        .skip(1)
                        .filter_map(|line| {
                            line.split_once(':').map(|(k, v)| {
                                (k.to_ascii_lowercase(), v.trim().to_owned())
                            })
                        })
                        .collect();
                    let content_length: usize = headers["content-length"].parse().unwrap();
                    while bytes.len() < end + content_length {
                        let n = tls.read(&mut buf).await.unwrap();
                        assert!(n > 0 && bytes.len() + n <= 32 * 1024);
                        bytes.extend_from_slice(&buf[..n]);
                    }
                    assert_eq!(
                        headers.get("authorization").map(String::as_str),
                        Some("Bearer saml-final-opaque-token"),
                        "live HTTPS MCP request must carry the SAML-exchanged bearer token"
                    );
                    let envelope: serde_json::Value =
                        serde_json::from_slice(&bytes[end..end + content_length]).unwrap();
                    assert_eq!(envelope["method"].as_str(), Some(expected_method));
                    assert_eq!(
                        envelope["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                        FINAL_PROTOCOL_VERSION
                    );
                    assert_eq!(
                        envelope["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]
                            ["extensions"]["io.modelcontextprotocol/enterprise-managed-authorization"],
                        json!({}),
                        "live HTTPS MCP request must carry exact empty enterprise declaration"
                    );
                    mcp_posts.fetch_add(1, Ordering::SeqCst);
                    let id = envelope["id"].clone();
                    let result = if expected_method == "server/discover" {
                        json!({
                            "resultType": "complete",
                            "supportedVersions": [FINAL_PROTOCOL_VERSION],
                            "capabilities": { "tools": {} },
                            "_meta": { "io.modelcontextprotocol/serverInfo": { "name": "saml-tls-peer", "version": "1" } },
                            "ttlMs": 60_000,
                            "cacheScope": "private"
                        })
                    } else {
                        json!({
                            "resultType": "complete",
                            "content": [{ "type": "text", "text": "saml-tls-ok" }],
                            "isError": false
                        })
                    };
                    let body = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result
                    }))
                    .unwrap();
                    let wire = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    tls.write_all(wire.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                    tls.shutdown().await.unwrap();
                }
            };

            let plan = ClientProtocolPlan::http(
                ProtocolPolicy::ModernOnly,
                Some(resource.clone()),
                None,
                None,
                "saml-live-tls".to_owned(),
                "saml-live-tls".to_owned(),
                "https".to_owned(),
                1,
                1,
                0,
            )
            .unwrap();
            let drive_client = async {
                let mut client = ClientBuilder::new()
                    .protocol_plan(plan)
                    .http_bearer_credential(credential)
                    .http_resource_root_certificate(resource.clone(), root)
                    .unwrap()
                    .connect_http_client_with_cx(&cx)
                    .await
                    .expect("live loopback HTTPS connect with SAML credential must succeed");
                let call_result = client
                    .call_tool(&cx, "saml_echo", json!({"msg": "tls"}))
                    .await
                    .expect("live loopback HTTPS tools/call with SAML credential must succeed");
                let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = call_result
                else {
                    panic!("expected Final ToolsCall result over live HTTPS");
                };
                assert!(!result.payload.is_error);
                assert_eq!(result.payload.content.len(), 1);
                client
            };

            let mut server_fut = std::pin::pin!(serve_two_tls_requests);
            let mut client_fut = std::pin::pin!(drive_client);
            let mut server_done = false;
            let mut client_out = None;
            let mut client = poll_fn(|task| {
                if !server_done && server_fut.as_mut().poll(task).is_ready() {
                    server_done = true;
                }
                if client_out.is_none()
                    && let Poll::Ready(c) = client_fut.as_mut().poll(task)
                {
                    client_out = Some(c);
                }
                if server_done && client_out.is_some() {
                    Poll::Ready(client_out.take().unwrap())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(mcp_posts.load(Ordering::SeqCst), 2);

            // Planted negative (RH-5): Revoking EnterpriseHttpPolicy immediately blocks
            // subsequent live HTTPS calls BEFORE touching TLS (zero new server requests).
            http_policy.revoke();
            let revoked_call = client
                .call_tool(&cx, "saml_echo", json!({"msg": "after-revoke"}))
                .await;
            assert!(
                revoked_call.is_err(),
                "revoked EnterpriseHttpPolicy must refuse subsequent live HTTPS call"
            );
            assert_eq!(
                mcp_posts.load(Ordering::SeqCst),
                2,
                "revoked call must fail locally before opening a TLS connection"
            );
            let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                listener.poll_accept(&mut noop_cx).is_pending(),
                "revoked call must not initiate any TCP/TLS accept"
            );

            idp_provider.revoke();
            ras_provider.revoke();
        });
    }

    #[test]
    fn authorize_http_saml_refresh_with_provider_rotates_credentials_and_enforces_negatives() {
        use super::super::credentials::EnterpriseCredentialRole;
        use super::super::credentials::tests::CredentialStoreFixture;
        use super::super::http::EnterpriseHttpPolicy;
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::EnterpriseClientAuthentication;
        use super::super::response::tests::{
            ScriptedExchangePoster, driver_with_poster, ok_exchange_response,
            profile_for_http_resource, protected_exchange_provider, run_exchange_async,
        };
        use super::super::response::{
            EnterpriseAuthorizationStage, EnterpriseHttpSamlRefreshAuthorization,
            EnterpriseOAuthErrorCode,
        };
        use std::sync::Arc;

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource =
                CanonicalHttpUrl::parse("https://mcp.example/saml-s06-composed").unwrap();
            let profile = profile_for_http_resource(
                &["read"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                33,
            );
            let policy = saml_policy(&saml_metadata_xml());
            let saml_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let id_jag_keys = id_jag_keys_for_profile(&profile);
            let metadata_deadline = Instant::now() + Duration::from_mins(1);
            let http_policy = EnterpriseHttpPolicy::new(
                profile.clone(),
                saml_mappings.snapshot().clone(),
                metadata_deadline,
                metadata_deadline,
            )
            .unwrap();
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "saml-s06-composed-idp-secret",
            )
            .await;
            let (ras_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "saml-s06-composed-ras-secret",
            )
            .await;
            let replay_fixture = super::super::replay::tests::ExchangeReplayFixture::new(&cx);

            let refresh_body_gen1 = serde_json::to_vec(&json!({
                "access_token": "saml-composed-refresh-gen1",
                "issued_token_type": REFRESH_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 600,
                "scope": "read"
            }))
            .unwrap();
            let mut jag_rot1: serde_json::Value =
                serde_json::from_slice(&saml_id_jag_body_for_resource(resource.as_str())).unwrap();
            jag_rot1["refresh_token"] = json!("saml-composed-refresh-gen2");
            let jag_rot1_bytes = serde_json::to_vec(&jag_rot1).unwrap();
            let mut jag_rot2 = jag_rot1.clone();
            jag_rot2["refresh_token"] = json!("saml-composed-refresh-gen3");
            let jag_rot2_bytes = serde_json::to_vec(&jag_rot2).unwrap();
            let mut access_body_1 = saml_access_body();
            access_body_1["resource"] = json!(resource.as_str());
            access_body_1["access_token"] = json!("saml-composed-bearer-1");
            let access_bytes_1 = serde_json::to_vec(&access_body_1).unwrap();
            let mut access_body_2 = access_body_1.clone();
            access_body_2["access_token"] = json!("saml-composed-bearer-2");
            let access_bytes_2 = serde_json::to_vec(&access_body_2).unwrap();

            // 1. Positive: Stage 1a followed by two consecutive composed refresh-to-HTTP
            //    rotations (gen1 -> bearer1 + gen2, gen2 -> bearer2 + gen3).
            let poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    jag_rot1_bytes.clone(),
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_bytes_1,
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    jag_rot2_bytes,
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    access_bytes_2,
                )),
            ]);
            let (driver, _) = driver_with_poster(profile.clone(), Arc::clone(&poster));
            let reserved_1 = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_pos_1",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: refresh_gen1,
                ..
            } = driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    reserved_1,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected initial refresh custody");
            };
            let family_handle = refresh_gen1.revocation_handle();
            let outcome_1 = driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    refresh_gen1,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("first composed refresh-to-HTTP cycle must succeed");
            assert_eq!(outcome_1.stage, EnterpriseAuthorizationStage::AccessToken);
            let EnterpriseResponseOutcome::Success {
                value: bearer_1, ..
            } = outcome_1.outcome
            else {
                panic!("expected first BoundBearerCredential");
            };
            assert_eq!(bearer_1.resource().as_str(), resource.as_str());
            let refresh_gen2 = outcome_1
                .rotated_refresh_token
                .expect("expected rotated gen-2 custody on success");
            assert_eq!(refresh_gen2.generation(), 2);
            assert_eq!(refresh_gen2.remaining_rotations(), 1);

            let outcome_2 = driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    refresh_gen2,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(2),
                )
                .await
                .expect("second composed refresh-to-HTTP cycle must succeed");
            assert_eq!(outcome_2.stage, EnterpriseAuthorizationStage::AccessToken);
            let EnterpriseResponseOutcome::Success {
                value: bearer_2, ..
            } = outcome_2.outcome
            else {
                panic!("expected second BoundBearerCredential");
            };
            assert_eq!(bearer_2.resource().as_str(), resource.as_str());
            let refresh_gen3 = outcome_2
                .rotated_refresh_token
                .expect("expected rotated gen-3 custody on success");
            assert_eq!(refresh_gen3.generation(), 3);
            assert_eq!(refresh_gen3.remaining_rotations(), 0);
            assert_eq!(poster.take_recorded().len(), 5);

            // 2. Planted negative (RH-5): External family revocation refuses before
            //    acquiring credentials or dispatching any HTTP request.
            family_handle.revoke();
            let rev_poster = ScriptedExchangePoster::new(vec![]);
            let (rev_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&rev_poster));
            let rev_err = rev_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    refresh_gen3,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(3),
                )
                .await
                .err()
                .expect("revoked refresh family must fail closed");
            assert_eq!(rev_err, EnterpriseExchangeError::ReservationRejected);
            assert!(rev_poster.take_recorded().is_empty());

            // 3. Planted negative (RH-5): Stage 2 Resource-AS denial (`access_denied`)
            //    drops any Stage-1b rotated refresh token fail-closed (`rotated_refresh_token.is_none()`),
            //    and Stage 1b `insufficient_user_authentication` returns typed IdJag StepUpRequired.
            let mut stage2_denied_resp = ok_exchange_response(
                "as.example",
                "test-root-rev-1",
                serde_json::to_vec(&json!({
                    "error": "access_denied"
                }))
                .unwrap(),
            );
            stage2_denied_resp.status = 400;
            let mut stage1b_stepup_resp = ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                serde_json::to_vec(&json!({
                    "error": "insufficient_user_authentication",
                    "max_age": 30
                }))
                .unwrap(),
            );
            stage1b_stepup_resp.status = 400;
            let stepup_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    jag_rot1_bytes,
                )),
                Ok(stage2_denied_resp),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(stage1b_stepup_resp),
            ]);
            let (stepup_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&stepup_poster));
            let res_stage2_deny = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_s2_deny",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: s2_deny_custody,
                ..
            } = stepup_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_stage2_deny,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for Stage 2 denial test");
            };
            let s2_deny_outcome = stepup_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    s2_deny_custody,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("Stage 2 access_denied must return typed Denied outcome");
            assert_eq!(
                s2_deny_outcome.stage,
                EnterpriseAuthorizationStage::AccessToken
            );
            let EnterpriseResponseOutcome::Denied {
                denial: s2_denial, ..
            } = s2_deny_outcome.outcome
            else {
                panic!("expected AccessToken Denied outcome");
            };
            assert_eq!(s2_denial.code(), EnterpriseOAuthErrorCode::AccessDenied);
            assert!(
                s2_deny_outcome.rotated_refresh_token.is_none(),
                "Stage 2 denial must drop and never release the rotated refresh token"
            );

            let res_stepup = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_stepup",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: stepup_custody,
                ..
            } = stepup_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_stepup,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for Stage 1b step-up test");
            };
            let stepup_outcome = stepup_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    stepup_custody,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("Stage 1b step-up must return typed StepUpRequired outcome");
            assert_eq!(stepup_outcome.stage, EnterpriseAuthorizationStage::IdJag);
            assert!(matches!(
                stepup_outcome.outcome,
                EnterpriseResponseOutcome::StepUpRequired { .. }
            ));
            assert!(stepup_outcome.rotated_refresh_token.is_none());

            // 4. Planted negative (RH-5): Stage 1b `invalid_grant` returns typed IdJag
            //    Denied outcome with zero rotated token AND revokes the family handle.
            let mut ig_resp = ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                serde_json::to_vec(&json!({"error": "invalid_grant"})).unwrap(),
            );
            ig_resp.status = 400;
            let ig_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body_gen1.clone(),
                )),
                Ok(ig_resp),
            ]);
            let (ig_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&ig_poster));
            let res_ig = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_ig",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: ig_custody, ..
            } = ig_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_ig,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for invalid_grant composed test");
            };
            let ig_family = ig_custody.revocation_handle();
            let ig_outcome = ig_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    ig_custody,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("Stage 1b invalid_grant must return typed Denied outcome");
            assert_eq!(ig_outcome.stage, EnterpriseAuthorizationStage::IdJag);
            let EnterpriseResponseOutcome::Denied { denial, .. } = ig_outcome.outcome else {
                panic!("expected Denied outcome for Stage 1b invalid_grant");
            };
            assert_eq!(denial.code(), EnterpriseOAuthErrorCode::InvalidGrant);
            assert!(ig_outcome.rotated_refresh_token.is_none());
            assert!(
                ig_family.is_revoked(),
                "composed Stage 1b invalid_grant must irreversibly revoke family handle"
            );

            // 5. Planted negative (RH-5): Revoked Resource-AS provider fails pre-admission
            //    BEFORE dispatching Stage 1b POST (zero IdP traffic wasted).
            let (revoked_ras, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "saml-s06-revoked-ras-secret",
            )
            .await;
            revoked_ras.revoke();
            let pre_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                refresh_body_gen1.clone(),
            ))]);
            let (pre_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&pre_poster));
            let res_pre = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_rev_ras",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: pre_custody, ..
            } = pre_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_pre,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for revoked-RAS test");
            };
            let pre_err = pre_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    pre_custody,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &revoked_ras,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("revoked Resource-AS provider must fail pre-admission");
            assert!(matches!(
                pre_err,
                EnterpriseExchangeError::CredentialRejected(_)
            ));
            assert_eq!(
                pre_poster.take_recorded().len(),
                1,
                "revoked Resource-AS provider must abort before dispatching Stage 1b POST"
            );

            // 6. Planted negative (RH-5): Revoked EnterpriseHttpPolicy fails pre-admission
            //    with zero Stage 1b network traffic.
            let pol_poster = ScriptedExchangePoster::new(vec![Ok(ok_exchange_response(
                "idp.example",
                "test-root-rev-1",
                refresh_body_gen1,
            ))]);
            let (pol_driver, _) = driver_with_poster(profile.clone(), Arc::clone(&pol_poster));
            let res_pol = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_rev_pol",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: pol_custody, ..
            } = pol_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_pol,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for revoked-policy test");
            };
            http_policy.revoke();
            let pol_err = pol_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    pol_custody,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: None,
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .err()
                .expect("revoked EnterpriseHttpPolicy must fail pre-admission");
            assert!(matches!(
                pol_err,
                EnterpriseExchangeError::AuthorizationPolicyRejected(_)
            ));
            assert_eq!(
                pol_poster.take_recorded().len(),
                1,
                "revoked HTTP policy must abort before dispatching Stage 1b POST"
            );

            idp_provider.revoke();
            ras_provider.revoke();
        });
    }

    #[test]
    fn authorize_http_saml_refresh_with_provider_aborts_mid_flight_on_external_family_revocation_and_narrows_scopes()
     {
        use std::collections::VecDeque;
        use std::future::poll_fn;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::task::Poll;

        use fastmcp_transport::{GuardedHttpFetchError, GuardedHttpFetchResponse, GuardedHttpsUrl};

        use super::super::credentials::EnterpriseCredentialRole;
        use super::super::credentials::tests::CredentialStoreFixture;
        use super::super::http::EnterpriseHttpPolicy;
        use super::super::identity::EnterpriseSamlSubjectMappingTable;
        use super::super::policy::{EnterpriseClientAuthentication, RequestedEnterpriseScopeSet};
        use super::super::response::tests::{
            ExchangePoster, RecordedPost, ScriptedExchangePoster, driver_with_custom_poster,
            driver_with_poster, ok_exchange_response, profile_for_http_resource,
            protected_exchange_provider, run_exchange_async,
        };
        use super::super::response::{
            EnterpriseAuthorizationStage, EnterpriseHttpSamlRefreshAuthorization,
        };

        struct ParkingExchangePoster {
            responses:
                Mutex<VecDeque<Option<Result<GuardedHttpFetchResponse, GuardedHttpFetchError>>>>,
            recorded: Mutex<Vec<RecordedPost>>,
            parked_calls: Arc<AtomicUsize>,
        }

        impl ParkingExchangePoster {
            fn new(
                responses: Vec<Option<Result<GuardedHttpFetchResponse, GuardedHttpFetchError>>>,
                parked_calls: Arc<AtomicUsize>,
            ) -> Arc<Self> {
                Arc::new(Self {
                    responses: Mutex::new(responses.into()),
                    recorded: Mutex::new(Vec::new()),
                    parked_calls,
                })
            }

            fn take_recorded(&self) -> Vec<RecordedPost> {
                std::mem::take(&mut *self.recorded.lock().unwrap())
            }
        }

        impl ExchangePoster for ParkingExchangePoster {
            fn post<'a>(
                &'a self,
                _cx: &'a asupersync::Cx,
                url: &'a GuardedHttpsUrl,
                request: &'a GuardedHttpRequest,
                _lifetime: Arc<dyn Send + Sync>,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<GuardedHttpFetchResponse, GuardedHttpFetchError>,
                        > + Send
                        + 'a,
                >,
            > {
                self.recorded.lock().unwrap().push(RecordedPost {
                    host: url.host().to_owned(),
                    content_type: request.content_type().to_owned(),
                    has_authorization: request.has_authorization(),
                    body: String::from_utf8(request.body().to_vec()).expect("utf-8 form body"),
                });
                let next = self
                    .responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("scripted parking exchange response");
                let parked_calls = Arc::clone(&self.parked_calls);
                Box::pin(async move {
                    if let Some(result) = next {
                        result
                    } else {
                        parked_calls.fetch_add(1, Ordering::SeqCst);
                        std::future::pending().await
                    }
                })
            }
        }

        run_exchange_async(async {
            let cx = asupersync::Cx::current().unwrap();
            let resource =
                CanonicalHttpUrl::parse("https://mcp.example/saml-s06-midflight").unwrap();
            let profile = profile_for_http_resource(
                &["read", "write"],
                EnterpriseClientAuthentication::ClientSecretBasic,
                EnterpriseClientAuthentication::ClientSecretPost,
                resource.as_str(),
                34,
            );
            let policy = saml_policy(&saml_metadata_xml());
            let saml_mappings = EnterpriseSamlSubjectMappingTable::from_trusted_configuration(
                &profile,
                &policy,
                saml_subject_configuration(&profile),
                vec![saml_subject_row()],
                now(),
            )
            .unwrap();
            let id_jag_keys = id_jag_keys_for_profile(&profile);
            let metadata_deadline = Instant::now() + Duration::from_mins(1);
            let http_policy = EnterpriseHttpPolicy::new(
                profile.clone(),
                saml_mappings.snapshot().clone(),
                metadata_deadline,
                metadata_deadline,
            )
            .unwrap();
            let cred_fixture = CredentialStoreFixture::new(&cx).await;
            let (idp_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::Idp,
                "saml-s06-midflight-idp-secret",
            )
            .await;
            let (ras_provider, _) = protected_exchange_provider(
                &cx,
                &cred_fixture,
                &profile,
                saml_mappings.snapshot(),
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                "saml-s06-midflight-ras-secret",
            )
            .await;
            let replay_fixture = super::super::replay::tests::ExchangeReplayFixture::new(&cx);

            let refresh_body = serde_json::to_vec(&json!({
                "access_token": "saml-midflight-refresh-gen1",
                "issued_token_type": REFRESH_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 600,
                "scope": "read write"
            }))
            .unwrap();
            let read_only_jag = sign_rs256_jwt(
                ID_JAG_PRIVATE_KEY_PKCS8,
                &json!({"alg":"RS256","typ":"oauth-id-jag+jwt","kid":"id-jag-key-1"}),
                &json!({
                    "iss":IDP_ISSUER,"sub":"alice-resource-sub","aud":"https://as.example",
                    "client_id":"native-resource","jti":"midflight-read-only-jag",
                    "iat":NOW_SECS-10,"exp":NOW_SECS+180,"resource":resource.as_str(),
                    "scope":"read"
                }),
            );
            let jag_rot_bytes = serde_json::to_vec(&json!({
                "access_token": read_only_jag,
                "issued_token_type": ID_JAG_TOKEN_TYPE,
                "token_type": "N_A",
                "expires_in": 180,
                "scope": "read",
                "refresh_token": "saml-midflight-refresh-gen2"
            }))
            .unwrap();

            // 1. Mid-flight reactive revocation during Stage 2 POST (after Stage 1b already
            //    produced a rotated refresh token) immediately aborts without waiting for the
            //    30s deadline and never releases the rotated refresh token.
            let parked_stage2 = Arc::new(AtomicUsize::new(0));
            let s2_poster = ParkingExchangePoster::new(
                vec![
                    Some(Ok(ok_exchange_response(
                        "idp.example",
                        "test-root-rev-1",
                        refresh_body.clone(),
                    ))),
                    Some(Ok(ok_exchange_response(
                        "idp.example",
                        "test-root-rev-1",
                        jag_rot_bytes.clone(),
                    ))),
                    None,
                ],
                Arc::clone(&parked_stage2),
            );
            let (s2_driver, _) = driver_with_custom_poster(
                profile.clone(),
                Arc::clone(&s2_poster) as Arc<dyn ExchangePoster>,
            );
            let res_s2 = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_midflight_s2",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: custody_s2, ..
            } = s2_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_s2,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for mid-flight Stage 2 revocation");
            };
            let family_s2 = custody_s2.revocation_handle();
            let read_only_override =
                RequestedEnterpriseScopeSet::from_literals(["read".to_owned()]).unwrap();
            let start_s2 = Instant::now();
            let mut fut_s2 = Box::pin(s2_driver.authorize_http_saml_refresh_with_provider(
                &cx,
                custody_s2,
                EnterpriseHttpSamlRefreshAuthorization {
                    idp_credentials: &idp_provider,
                    resource_as_credentials: &ras_provider,
                    id_jag_keys: &id_jag_keys,
                    subject_mappings: &saml_mappings,
                    http_policy: &http_policy,
                    idp_tenant: TenantExpectation::SingleTenant,
                    resource_tenant: ResourceTenantExpectation::SingleTenant,
                    requested_scopes_override: Some(&read_only_override),
                    max_rotated_refresh_lifetime: Duration::from_hours(1),
                    deadline: cx.now().saturating_add_nanos(30_000_000_000),
                },
                now() + Duration::from_secs(1),
            ));
            let mut revoked_s2 = false;
            let err_s2 = poll_fn(|task| {
                let polled = fut_s2.as_mut().poll(task);
                if polled.is_ready() {
                    return polled;
                }
                if !revoked_s2 && parked_stage2.load(Ordering::SeqCst) == 1 {
                    revoked_s2 = true;
                    family_s2.revoke();
                }
                Poll::Pending
            })
            .await
            .err()
            .expect("mid-flight Stage 2 external revocation must abort fail-closed");
            assert_eq!(err_s2, EnterpriseExchangeError::ReservationRejected);
            assert!(
                start_s2.elapsed() < Duration::from_secs(5),
                "mid-flight revocation must wake immediately instead of waiting for 30s deadline"
            );
            assert!(family_s2.is_revoked());
            assert_eq!(s2_poster.take_recorded().len(), 3);

            // 2. Mid-flight reactive revocation during standalone Stage 1b POST immediately
            //    wakes and fails closed with ReservationRejected.
            let parked_stage1b = Arc::new(AtomicUsize::new(0));
            let s1b_poster = ParkingExchangePoster::new(
                vec![
                    Some(Ok(ok_exchange_response(
                        "idp.example",
                        "test-root-rev-1",
                        refresh_body.clone(),
                    ))),
                    None,
                ],
                Arc::clone(&parked_stage1b),
            );
            let (s1b_driver, _) = driver_with_custom_poster(
                profile.clone(),
                Arc::clone(&s1b_poster) as Arc<dyn ExchangePoster>,
            );
            let res_s1b = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_midflight_s1b",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: custody_s1b, ..
            } = s1b_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_s1b,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected refresh custody for mid-flight Stage 1b revocation");
            };
            let family_s1b = custody_s1b.revocation_handle();
            let start_s1b = Instant::now();
            let mut fut_s1b = Box::pin(
                s1b_driver.exchange_saml_refresh_token_for_id_jag_with_provider(
                    &cx,
                    custody_s1b,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    &id_jag_keys,
                    TenantExpectation::SingleTenant,
                    ResourceTenantExpectation::SingleTenant,
                    Some(&read_only_override),
                    Duration::from_hours(1),
                    now() + Duration::from_secs(1),
                ),
            );
            let mut revoked_s1b = false;
            let err_s1b = poll_fn(|task| {
                let polled = fut_s1b.as_mut().poll(task);
                if polled.is_ready() {
                    return polled;
                }
                if !revoked_s1b && parked_stage1b.load(Ordering::SeqCst) == 1 {
                    revoked_s1b = true;
                    family_s1b.revoke();
                }
                Poll::Pending
            })
            .await
            .err()
            .expect("mid-flight Stage 1b external revocation must abort fail-closed");
            assert_eq!(err_s1b, EnterpriseExchangeError::ReservationRejected);
            assert!(
                start_s1b.elapsed() < Duration::from_secs(5),
                "standalone Stage 1b revocation must wake immediately"
            );
            assert!(family_s1b.is_revoked());
            assert_eq!(s1b_poster.take_recorded().len(), 2);

            // 3. Composed scope narrowing (`["read", "write"]` -> `Some(["read"])`) binds a
            //    narrowed bearer credential while preserving the rotated refresh family's
            //    originally granted scopes (`["read", "write"]`).
            let mut narrow_access = saml_access_body();
            narrow_access["resource"] = json!(resource.as_str());
            narrow_access["scope"] = json!("read");
            narrow_access["access_token"] = json!("saml-narrowed-composed-bearer");
            let narrow_poster = ScriptedExchangePoster::new(vec![
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    refresh_body,
                )),
                Ok(ok_exchange_response(
                    "idp.example",
                    "test-root-rev-1",
                    jag_rot_bytes,
                )),
                Ok(ok_exchange_response(
                    "as.example",
                    "test-root-rev-1",
                    serde_json::to_vec(&narrow_access).unwrap(),
                )),
            ]);
            let (narrow_driver, _) =
                driver_with_poster(profile.clone(), Arc::clone(&narrow_poster));
            let res_narrow = reserve_test_saml(
                &cx,
                &replay_fixture,
                &profile,
                &policy,
                "_saml_s06_composed_narrow",
            )
            .await
            .unwrap();
            let EnterpriseResponseOutcome::Success {
                value: narrow_custody,
                ..
            } = narrow_driver
                .exchange_reserved_saml_grant_for_refresh_token_with_provider(
                    &cx,
                    res_narrow,
                    &idp_provider,
                    saml_mappings.snapshot(),
                    TenantExpectation::SingleTenant,
                    None,
                    Duration::from_hours(1),
                    2,
                    now(),
                )
                .await
                .unwrap()
                .0
            else {
                panic!("expected wide refresh custody for scope-narrowing test");
            };
            assert_eq!(
                narrow_custody.granted_scopes(),
                &["read".to_owned(), "write".to_owned()]
            );
            let narrow_outcome = narrow_driver
                .authorize_http_saml_refresh_with_provider(
                    &cx,
                    narrow_custody,
                    EnterpriseHttpSamlRefreshAuthorization {
                        idp_credentials: &idp_provider,
                        resource_as_credentials: &ras_provider,
                        id_jag_keys: &id_jag_keys,
                        subject_mappings: &saml_mappings,
                        http_policy: &http_policy,
                        idp_tenant: TenantExpectation::SingleTenant,
                        resource_tenant: ResourceTenantExpectation::SingleTenant,
                        requested_scopes_override: Some(&read_only_override),
                        max_rotated_refresh_lifetime: Duration::from_hours(1),
                        deadline: cx.now().saturating_add_nanos(30_000_000_000),
                    },
                    now() + Duration::from_secs(1),
                )
                .await
                .expect("narrowed composed refresh-to-HTTP cycle must succeed");
            assert_eq!(
                narrow_outcome.stage,
                EnterpriseAuthorizationStage::AccessToken
            );
            let EnterpriseResponseOutcome::Success { value: bearer, .. } = narrow_outcome.outcome
            else {
                panic!("expected narrowed BoundBearerCredential");
            };
            assert_eq!(bearer.resource().as_str(), resource.as_str());
            let rotated = narrow_outcome
                .rotated_refresh_token
                .expect("expected rotated refresh custody");
            assert_eq!(rotated.generation(), 2);
            assert_eq!(
                rotated.granted_scopes(),
                &["read".to_owned(), "write".to_owned()],
                "rotated refresh family must retain Stage-1a granted scopes after a downscoped Stage-1b call"
            );
            let recorded = narrow_poster.take_recorded();
            assert_eq!(recorded.len(), 3);
            assert!(
                recorded[1].body.contains("scope=read") && !recorded[1].body.contains("write"),
                "Stage 1b POST must send narrowed scope=read only: {}",
                recorded[1].body
            );

            idp_provider.revoke();
            ras_provider.revoke();
        });
    }
}
