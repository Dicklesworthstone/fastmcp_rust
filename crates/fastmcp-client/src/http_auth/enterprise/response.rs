//! Composed admission of OIDC, ID-JAG and final enterprise token responses.
//!
//! Bounded response admission and an explicit guarded HTTPS exchange driver.
//!
//! The driver binds each protected grant to its original profile before
//! serialization, requires durable identity-assertion reservation before ID-JAG
//! exchange, keeps the three grant forms distinct, and consumes inputs on every
//! outcome. Resource-AS redemption requires an exact preexisting subject mapping
//! between the original verified OIDC identity and its returned signed ID-JAG.
//! Provider-backed entry points acquire role-bound credentials from an exact
//! protected blob revision and retain revocable custody through the exchange.
//! Protected entry points retain sealed browser/code provenance through replay,
//! both later exchanges and policy-owned HTTP credentials. Local codecs remain
//! explicit components and cannot manufacture that provenance. Provider and
//! identity/deployment qualification remain additional requirements for the
//! complete enterprise profile. Embeddings run synchronous signature admission
//! on their caller-owned bounded CPU lane.

#[cfg(test)]
pub(in crate::http_auth) mod tests;
mod wire;

use std::fmt;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::http::h1::Request as H1Request;
use asupersync::security::SecretString;
use asupersync::time::Sleep;
use asupersync::types::Time;
use fastmcp_core::runtime::CallerContextFuture;
use fastmcp_core::{AccessToken, CanonicalHttpUrl, Sha256Digest};
#[cfg(test)]
use fastmcp_transport::GuardedHttpFetchResponse;
use fastmcp_transport::{
    GuardedHttpConfidentialResponse, GuardedHttpFetchError, GuardedHttpFetcher,
    GuardedHttpPeerProvenance, GuardedHttpRequest, GuardedHttpsUrl,
};

use super::credentials::{
    EnterpriseClientCredentialProvider, EnterpriseCredentialError, EnterpriseCredentialLease,
    EnterpriseCredentialProvenance, EnterpriseCredentialRole,
};
use super::http::{EnterpriseHttpPolicy, EnterpriseHttpPolicyError};
use super::identity::{
    EnterpriseIdentityError, EnterpriseIdentitySnapshotKey, EnterpriseSamlSubjectMappingTable,
    EnterpriseSubjectMappingTable, LocalEnterpriseSubjectId,
};
use super::oidc::{OidcAuthorizationCodeAssertionEvidence, OidcCodeFlowError, OidcCodeGrant};
use super::policy::{
    EnterpriseClientAuthentication, EnterpriseProfile, ID_JAG_TOKEN_TYPE, IdJagGrantedScopeSet,
    JWT_BEARER_GRANT, RequestedEnterpriseScopeSet, TOKEN_EXCHANGE_GRANT,
};
use super::replay::{
    IdentityAssertionExchangeGuard, IdentityAssertionReplay, IdentityAssertionReplayError,
    ReservedIdentityAssertion, ReservedSamlAssertionGrant,
};
use super::saml::{NormalizedEnterpriseIdentity, SamlExchangedIdJag};
use super::verification::disclosure::{IdJagDisclosureFacts, IdJagDisclosurePolicy};
use super::verification::{
    IdJagExpectations, IdJagVerificationKeys, JwtTimePolicy, OidcIdTokenExpectations,
    OidcVerificationKeys, ResourceTenantExpectation, TenantExpectation, VerifiedIdJag,
    VerifiedOidcIdToken, verify_id_jag, verify_id_jag_with_disclosure, verify_oidc_id_token,
};
use crate::http_auth::BoundBearerCredential;

/// Fixed diagnostics retain no tokens, claims, scopes, issuer text or peer body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnterpriseResponseError {
    InvalidPolicy,
    InvalidResponse,
    InvalidHeaders,
    InvalidCachePolicy,
    UnexpectedStatus,
    PolicyBindingMismatch,
    AssertionRejected,
    ScopeRejected,
    InvalidLifetime,
}

impl fmt::Display for EnterpriseResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPolicy => "invalid enterprise response policy",
            Self::InvalidResponse => "enterprise token response rejected",
            Self::InvalidHeaders => "enterprise token response headers rejected",
            Self::InvalidCachePolicy => "enterprise token response cache policy rejected",
            Self::UnexpectedStatus => "enterprise token response status does not match its body",
            Self::PolicyBindingMismatch => {
                "enterprise assertion key authority differs from the selected profile"
            }
            Self::AssertionRejected => "enterprise signed assertion rejected",
            Self::ScopeRejected => "enterprise scope grants are inconsistent",
            Self::InvalidLifetime => "enterprise token lifetime rejected",
        })
    }
}
impl std::error::Error for EnterpriseResponseError {}

/// A borrowed response from its already-selected trusted token endpoint.
///
/// This value does not establish endpoint or transport provenance. An exchange
/// driver must separately bind the response to its actual dispatch receipt.
/// Refusals retain no body or header, and this type has no Debug implementation.
pub struct EnterpriseTokenResponse<'a> {
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnterpriseTokenResponseStage {
    OidcCode,
    IdJag,
    SamlRefreshToken,
    SamlRefreshToIdJag,
    AccessToken,
}

/// Redacted peer diagnostics. Cache bypass is mandatory independently of these
/// flags; missing no-store or Pragma alone does not invalidate a response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnterpriseCacheDiagnostics {
    missing_no_store: bool,
    missing_pragma_no_cache: bool,
}
impl EnterpriseCacheDiagnostics {
    pub const fn missing_no_store(self) -> bool {
        self.missing_no_store
    }

    /// Pragma is optional for the OIDC code response; that stage does not report
    /// its absence as peer nonconformance.
    pub const fn missing_pragma_no_cache(self) -> bool {
        self.missing_pragma_no_cache
    }
}

/// An unknown bounded OAuth error is discarded into Extension. Peer text cannot
/// select a retry, fallback, browser launch or local policy action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnterpriseOAuthErrorCode {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    InvalidTarget,
    AccessDenied,
    InteractionRequired,
    Extension,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnterpriseOAuthDenial {
    code: EnterpriseOAuthErrorCode,
    status: u16,
    basic_challenge: bool,
}
impl EnterpriseOAuthDenial {
    pub const fn code(self) -> EnterpriseOAuthErrorCode {
        self.code
    }
    pub const fn status(self) -> u16 {
        self.status
    }
    /// Distinguishes the matching Basic/401 rule from the OIDC/400 variant.
    pub const fn matched_basic_challenge(self) -> bool {
        self.basic_challenge
    }
}

/// This indication never restarts a flow. A caller must explicitly begin a new
/// authorization with fresh assertion custody and a new operation budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnterpriseStepUpRequired {
    maximum_authentication_age: Option<Duration>,
}
impl EnterpriseStepUpRequired {
    pub const fn maximum_authentication_age(self) -> Option<Duration> {
        self.maximum_authentication_age
    }
}

/// A stage-specific success, typed denial or first-stage step-up. Success owners
/// need not implement Clone or Debug and never expose their compact tokens.
pub enum EnterpriseResponseOutcome<T> {
    Success {
        value: T,
        cache: EnterpriseCacheDiagnostics,
    },
    Denied {
        denial: EnterpriseOAuthDenial,
        cache: EnterpriseCacheDiagnostics,
    },
    StepUpRequired {
        requirement: EnterpriseStepUpRequired,
        cache: EnterpriseCacheDiagnostics,
    },
}

/// Immutable finite bounds for local response validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnterpriseResponsePolicy {
    id_token_lifetime: Duration,
    id_jag_lifetime: Duration,
    access_token_lifetime: Duration,
    clock_skew: Duration,
    maximum_step_up_age: Duration,
}
impl Default for EnterpriseResponsePolicy {
    fn default() -> Self {
        Self {
            id_token_lifetime: Duration::from_secs(3600),
            id_jag_lifetime: Duration::from_secs(300),
            access_token_lifetime: Duration::from_secs(3600),
            clock_skew: Duration::from_secs(60),
            maximum_step_up_age: Duration::from_hours(24),
        }
    }
}
impl EnterpriseResponsePolicy {
    pub(super) const fn binding_durations(self) -> [Duration; 5] {
        [
            self.id_token_lifetime,
            self.id_jag_lifetime,
            self.access_token_lifetime,
            self.clock_skew,
            self.maximum_step_up_age,
        ]
    }

    pub fn new(
        id_token_lifetime: Duration,
        id_jag_lifetime: Duration,
        access_token_lifetime: Duration,
        clock_skew: Duration,
        maximum_step_up_age: Duration,
    ) -> Result<Self, EnterpriseResponseError> {
        if id_token_lifetime.is_zero()
            || id_token_lifetime > Duration::from_hours(24)
            || id_jag_lifetime.is_zero()
            || id_jag_lifetime > Duration::from_mins(15)
            || access_token_lifetime.is_zero()
            || access_token_lifetime > Duration::from_hours(24)
            || clock_skew > Duration::from_secs(300)
            || maximum_step_up_age > Duration::from_hours(24)
            || maximum_step_up_age.subsec_nanos() != 0
        {
            return Err(EnterpriseResponseError::InvalidPolicy);
        }
        JwtTimePolicy::new(id_token_lifetime, clock_skew)
            .map_err(|_| EnterpriseResponseError::InvalidPolicy)?;
        JwtTimePolicy::new(id_jag_lifetime, clock_skew)
            .map_err(|_| EnterpriseResponseError::InvalidPolicy)?;
        Ok(Self {
            id_token_lifetime,
            id_jag_lifetime,
            access_token_lifetime,
            clock_skew,
            maximum_step_up_age,
        })
    }
}

/// Locally verified identity facts and exclusive zeroizing assertion custody.
/// This is not the sealed authorization-code-flow receipt needed for exchange
/// activation; there is no compact-token getter or credential conversion.
pub struct EnterpriseIdentityAssertion {
    compact_assertion: SecretString,
    identity: VerifiedOidcIdToken,
    profile: EnterpriseProfile,
    policy: EnterpriseResponsePolicy,
    received_at: SystemTime,
    temporary_access_token_digest: [u8; 32],
    authorization_code_evidence: Option<Arc<OidcAuthorizationCodeAssertionEvidence>>,
}
impl EnterpriseIdentityAssertion {
    pub fn identity(&self) -> &VerifiedOidcIdToken {
        &self.identity
    }

    /// Replay admission must retain the complete profile that admitted this
    /// assertion. Equal issuer/client/key facts do not authorize a different
    /// deployment, registration, document set or scope allowance.
    pub(super) fn matches_profile(&self, profile: &EnterpriseProfile) -> bool {
        self.profile == *profile
    }

    /// Present only after the native protected browser/code/credential path.
    /// Local semantic admission and local confidential codecs cannot mint it.
    pub fn authorization_code_evidence(&self) -> Option<&OidcAuthorizationCodeAssertionEvidence> {
        self.authorization_code_evidence.as_deref()
    }

    pub(super) const fn temporary_access_token_digest(&self) -> [u8; 32] {
        self.temporary_access_token_digest
    }

    pub(super) fn attach_authorization_code_evidence(
        &mut self,
        evidence: OidcAuthorizationCodeAssertionEvidence,
    ) -> Result<(), OidcCodeFlowError> {
        if self.authorization_code_evidence.is_some() {
            return Err(OidcCodeFlowError::PersistentCustodyUnavailable);
        }
        evidence.admit_assertion(
            self.identity.compact_digest().as_bytes(),
            &self.temporary_access_token_digest,
        )?;
        self.authorization_code_evidence = Some(Arc::new(evidence));
        self.check_assertion_binding()
    }

    pub(super) fn authorization_code_guard(
        &self,
    ) -> Option<Arc<OidcAuthorizationCodeAssertionEvidence>> {
        self.authorization_code_evidence.as_ref().map(Arc::clone)
    }

    pub(super) fn take_authorization_code_evidence(
        &mut self,
    ) -> Option<Arc<OidcAuthorizationCodeAssertionEvidence>> {
        self.authorization_code_evidence.take()
    }

    /// Check the exact retained token again at each consuming boundary. Cached
    /// verified facts cannot license a different compact JWS with equal claims.
    pub(super) fn check_assertion_binding(&self) -> Result<(), OidcCodeFlowError> {
        let actual = fastmcp_core::crypto::sha256_bounded(
            self.compact_assertion.as_str().as_bytes(),
            MAX_ENTERPRISE_EXCHANGE_RESPONSE_BYTES,
        )
        .map_err(|_| OidcCodeFlowError::PersistentCustodyUnavailable)?;
        if actual != self.identity.compact_digest() {
            return Err(OidcCodeFlowError::PersistentCustodyUnavailable);
        }
        if let Some(evidence) = &self.authorization_code_evidence {
            evidence.admit_assertion(actual.as_bytes(), &self.temporary_access_token_digest)?;
        }
        Ok(())
    }
}

/// The signed ID-JAG, original request, IdP scope grant and earliest effective
/// expiry stay coupled. Local ownership is not resource-AS replay prevention.
pub struct EnterpriseIdJagResponse {
    compact_assertion: SecretString,
    assertion: VerifiedIdJag,
    profile: EnterpriseProfile,
    requested_scopes: Vec<String>,
    granted_scopes: IdJagGrantedScopeSet,
    resource: String,
    received_at: SystemTime,
    effective_expires_at: SystemTime,
    policy: EnterpriseResponsePolicy,
    used_basic: bool,
}
impl EnterpriseIdJagResponse {
    pub fn assertion(&self) -> &VerifiedIdJag {
        &self.assertion
    }
    pub fn requested_scopes(&self) -> &[String] {
        &self.requested_scopes
    }
    pub fn granted_scopes(&self) -> &[String] {
        self.granted_scopes.as_slice()
    }
    pub fn effective_expires_at(&self) -> SystemTime {
        self.effective_expires_at
    }

    /// Consumes this local owner while admitting one final token response.
    ///
    /// The required scalar resource and explicit scope are compared with the
    /// original profile and signed IdP grant. A denial or malformed response
    /// consumes this owner too. No assertion retry or token header is produced.
    /// JWT access-token verification, network receipts and issuer-side replay
    /// protection remain distinct from this response overlay.
    pub fn admit_access_token_response(
        self,
        response: EnterpriseTokenResponse<'_>,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<EnterpriseAccessTokenResponse>, EnterpriseResponseError>
    {
        if received_at < self.received_at || received_at >= self.effective_expires_at {
            return Err(EnterpriseResponseError::InvalidLifetime);
        }
        let (body, cache) = wire::admit(
            &response,
            EnterpriseTokenResponseStage::AccessToken,
            self.used_basic,
            self.policy.maximum_step_up_age.as_secs(),
        )?;
        let wire::AdmittedBody::Success(body) = body else {
            return terminal(body, cache);
        };
        if body.resource.as_deref() != Some(self.resource.as_str()) {
            return Err(EnterpriseResponseError::PolicyBindingMismatch);
        }
        let granted_scopes = self
            .granted_scopes
            .admit_access_grant(body.scope.as_deref())
            .map_err(|_| EnterpriseResponseError::ScopeRejected)?;
        let mut expires_at = bounded_expiry(
            received_at,
            body.expires_in,
            86_400,
            self.policy.access_token_lifetime,
            None,
        )?;
        let id_jag_disclosure = self.assertion.disclosure().cloned();
        if let Some(disclosure) = &id_jag_disclosure {
            expires_at = expires_at.min(disclosure.review_expires_at());
        }
        let token = body
            .access_token
            .ok_or(EnterpriseResponseError::InvalidResponse)?;
        if !AccessToken::is_valid_token68(token.as_str()) {
            return Err(EnterpriseResponseError::InvalidResponse);
        }
        Ok(EnterpriseResponseOutcome::Success {
            value: EnterpriseAccessTokenResponse {
                access_token: token,
                resource: self.resource,
                requested_scopes: self.requested_scopes,
                idp_granted_scopes: self.granted_scopes.as_slice().to_vec(),
                granted_scopes,
                expires_at,
                id_jag_disclosure,
            },
            cache,
        })
    }
}

/// The exact final response grant, with exclusive protected token custody.
///
/// This admits the response overlay, not the full exchange evidence or a JWT
/// access token's signature. There is no bearer conversion or MCP installation
/// method. The original request, signed IdP grant and final grant remain three
/// separate values so absence or narrowing cannot recreate authority.
pub struct EnterpriseAccessTokenResponse {
    access_token: SecretString,
    resource: String,
    requested_scopes: Vec<String>,
    idp_granted_scopes: Vec<String>,
    granted_scopes: Vec<String>,
    expires_at: SystemTime,
    id_jag_disclosure: Option<IdJagDisclosureFacts>,
}
impl EnterpriseAccessTokenResponse {
    pub fn resource(&self) -> &str {
        &self.resource
    }
    pub fn requested_scopes(&self) -> &[String] {
        &self.requested_scopes
    }
    pub fn idp_granted_scopes(&self) -> &[String] {
        &self.idp_granted_scopes
    }
    pub fn granted_scopes(&self) -> &[String] {
        &self.granted_scopes
    }
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
    /// Reviewed policy and admitted optional claim names, never claim values.
    pub fn id_jag_disclosure(&self) -> Option<&IdJagDisclosureFacts> {
        self.id_jag_disclosure.as_ref()
    }

    pub(super) fn access_token_str(&self) -> &str {
        self.access_token.as_str()
    }
}

impl EnterpriseProfile {
    /// Verifies the distinct OIDC code-token response. Its temporary access
    /// token is destroyed after optional at_hash validation, including when
    /// this branch legitimately omits expires_in. No access credential results.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_oidc_code_response(
        &self,
        response: EnterpriseTokenResponse<'_>,
        keys: &OidcVerificationKeys,
        nonce: &str,
        tenant: TenantExpectation<'_>,
        maximum_authentication_age: Option<Duration>,
        policy: EnterpriseResponsePolicy,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<EnterpriseIdentityAssertion>, EnterpriseResponseError>
    {
        if keys.issuer() != self.idp_issuer() || keys.generation() != self.oidc_key_generation() {
            return Err(EnterpriseResponseError::PolicyBindingMismatch);
        }
        let (body, cache) = wire::admit(
            &response,
            EnterpriseTokenResponseStage::OidcCode,
            self.idp_authentication() == EnterpriseClientAuthentication::ClientSecretBasic,
            policy.maximum_step_up_age.as_secs(),
        )?;
        let wire::AdmittedBody::Success(body) = body else {
            return terminal(body, cache);
        };
        if body.scope.as_deref().is_some_and(|scope| scope != "openid")
            || body.expires_in.is_some_and(|seconds| seconds > 86_400)
        {
            return Err(EnterpriseResponseError::InvalidResponse);
        }
        let access = body
            .access_token
            .ok_or(EnterpriseResponseError::InvalidResponse)?;
        if !AccessToken::is_valid_token68(access.as_str()) {
            return Err(EnterpriseResponseError::InvalidResponse);
        }
        let assertion = body
            .id_token
            .ok_or(EnterpriseResponseError::InvalidResponse)?;
        let expected = OidcIdTokenExpectations {
            client_id: self.idp_client_id(),
            nonce,
            access_token: Some(access.as_str()),
            tenant,
            max_authentication_age: maximum_authentication_age,
            time: JwtTimePolicy::new(policy.id_token_lifetime, policy.clock_skew)
                .map_err(|_| EnterpriseResponseError::InvalidPolicy)?,
        };
        let identity = verify_oidc_id_token(assertion.as_str(), keys, &expected, received_at)
            .map_err(|_| EnterpriseResponseError::AssertionRejected)?;
        if identity.expires_at() <= received_at {
            return Err(EnterpriseResponseError::InvalidLifetime);
        }
        let temporary_access_token_digest = fastmcp_core::crypto::sha256_bounded(
            access.as_str().as_bytes(),
            MAX_ENTERPRISE_EXCHANGE_RESPONSE_BYTES,
        )
        .map_err(|_| EnterpriseResponseError::InvalidResponse)?
        .into_bytes();
        // Only this digest survives. The temporary token never enters a bearer,
        // refresh, cache or result owner, including when at_hash is absent.
        drop(access);
        Ok(EnterpriseResponseOutcome::Success {
            value: EnterpriseIdentityAssertion {
                compact_assertion: assertion,
                identity,
                profile: self.clone(),
                policy,
                received_at,
                temporary_access_token_digest,
                authorization_code_evidence: None,
            },
            cache,
        })
    }

    /// Verifies the first token exchange under independently configured ID-JAG
    /// keys. This native subset requires the exact resource claim; it infers no
    /// single-resource mapping. JWT, expires_in and local-cap checks share one
    /// caller-sampled response-admission time.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_id_jag_response(
        &self,
        response: EnterpriseTokenResponse<'_>,
        keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        policy: EnterpriseResponsePolicy,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<EnterpriseIdJagResponse>, EnterpriseResponseError> {
        self.admit_id_jag_response_inner(
            response,
            keys,
            idp_tenant,
            resource_tenant,
            policy,
            None,
            received_at,
        )
    }

    /// Admits reviewed optional disclosures through the same signed grant and
    /// scope checks. Claim values are discarded. The review expiry bounds both
    /// this owner and any locally admitted final token; an expired policy cannot
    /// survive into a later stage. This does not establish policy attestation.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_id_jag_response_with_disclosure(
        &self,
        response: EnterpriseTokenResponse<'_>,
        keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        policy: EnterpriseResponsePolicy,
        disclosure: &IdJagDisclosurePolicy,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<EnterpriseIdJagResponse>, EnterpriseResponseError> {
        self.admit_id_jag_response_inner(
            response,
            keys,
            idp_tenant,
            resource_tenant,
            policy,
            Some(disclosure),
            received_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_id_jag_response_inner(
        &self,
        response: EnterpriseTokenResponse<'_>,
        keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        policy: EnterpriseResponsePolicy,
        disclosure: Option<&IdJagDisclosurePolicy>,
        received_at: SystemTime,
    ) -> Result<EnterpriseResponseOutcome<EnterpriseIdJagResponse>, EnterpriseResponseError> {
        if keys.issuer() != self.idp_issuer() || keys.generation() != self.id_jag_key_generation() {
            return Err(EnterpriseResponseError::PolicyBindingMismatch);
        }
        let (body, cache) = wire::admit(
            &response,
            EnterpriseTokenResponseStage::IdJag,
            self.idp_authentication() == EnterpriseClientAuthentication::ClientSecretBasic,
            policy.maximum_step_up_age.as_secs(),
        )?;
        let wire::AdmittedBody::Success(body) = body else {
            return terminal(body, cache);
        };
        let compact = body
            .access_token
            .ok_or(EnterpriseResponseError::InvalidResponse)?;
        let expected = IdJagExpectations {
            audience: self.resource_as_issuer(),
            client_id: self.resource_as_client_id(),
            resource: self.resource().as_str(),
            require_resource: true,
            idp_tenant,
            resource_tenant,
            time: JwtTimePolicy::new(policy.id_jag_lifetime, policy.clock_skew)
                .map_err(|_| EnterpriseResponseError::InvalidPolicy)?,
        };
        let assertion = match disclosure {
            Some(disclosure) => verify_id_jag_with_disclosure(
                compact.as_str(),
                keys,
                &expected,
                disclosure,
                received_at,
            ),
            None => verify_id_jag(compact.as_str(), keys, &expected, received_at),
        }
        .map_err(|_| EnterpriseResponseError::AssertionRejected)?;
        let granted_scopes = self
            .requested_scopes()
            .admit_id_jag_grant(body.scope.as_deref(), assertion.scope())
            .map_err(|_| EnterpriseResponseError::ScopeRejected)?;
        let mut effective_expires_at = bounded_expiry(
            received_at,
            body.expires_in,
            900,
            policy.id_jag_lifetime,
            Some(assertion.expires_at()),
        )?;
        if let Some(disclosure) = assertion.disclosure() {
            effective_expires_at = effective_expires_at.min(disclosure.review_expires_at());
        }
        Ok(EnterpriseResponseOutcome::Success {
            value: EnterpriseIdJagResponse {
                compact_assertion: compact,
                assertion,
                profile: self.clone(),
                requested_scopes: self.requested_scopes().as_slice().to_vec(),
                granted_scopes,
                resource: self.resource().as_str().to_owned(),
                received_at,
                effective_expires_at,
                policy,
                used_basic: self.resource_as_authentication()
                    == EnterpriseClientAuthentication::ClientSecretBasic,
            },
            cache,
        })
    }

    pub(super) fn admit_saml_refresh_token_wire(
        &self,
        response: EnterpriseTokenResponse<'_>,
        requested_scopes: &RequestedEnterpriseScopeSet,
        policy: EnterpriseResponsePolicy,
        max_lifetime: Duration,
        received_at: SystemTime,
    ) -> Result<
        EnterpriseResponseOutcome<(SecretString, RequestedEnterpriseScopeSet, SystemTime)>,
        EnterpriseResponseError,
    > {
        let (body, cache) = wire::admit(
            &response,
            EnterpriseTokenResponseStage::SamlRefreshToken,
            self.idp_authentication() == EnterpriseClientAuthentication::ClientSecretBasic,
            policy.maximum_step_up_age.as_secs(),
        )?;
        let wire::AdmittedBody::Success(body) = body else {
            return terminal(body, cache);
        };
        let token = body
            .access_token
            .ok_or(EnterpriseResponseError::InvalidResponse)?;
        let granted_scopes = requested_scopes
            .admit_refresh_grant(body.scope.as_deref())
            .map_err(|_| EnterpriseResponseError::ScopeRejected)?;
        if max_lifetime < Duration::from_secs(1) {
            return Err(EnterpriseResponseError::InvalidPolicy);
        }
        let max_seconds = max_lifetime.as_secs();
        let expires_at = bounded_expiry(
            received_at,
            body.expires_in,
            max_seconds,
            max_lifetime,
            None,
        )?;
        Ok(EnterpriseResponseOutcome::Success {
            value: (token, granted_scopes, expires_at),
            cache,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn admit_id_jag_response_with_optional_refresh(
        &self,
        response: EnterpriseTokenResponse<'_>,
        requested_scopes: &RequestedEnterpriseScopeSet,
        keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        policy: EnterpriseResponsePolicy,
        received_at: SystemTime,
    ) -> Result<
        EnterpriseResponseOutcome<(EnterpriseIdJagResponse, Option<SecretString>)>,
        EnterpriseResponseError,
    > {
        if keys.issuer() != self.idp_issuer() || keys.generation() != self.id_jag_key_generation() {
            return Err(EnterpriseResponseError::PolicyBindingMismatch);
        }
        let (body, cache) = wire::admit(
            &response,
            EnterpriseTokenResponseStage::SamlRefreshToIdJag,
            self.idp_authentication() == EnterpriseClientAuthentication::ClientSecretBasic,
            policy.maximum_step_up_age.as_secs(),
        )?;
        let wire::AdmittedBody::Success(body) = body else {
            return terminal(body, cache);
        };
        let compact = body
            .access_token
            .ok_or(EnterpriseResponseError::InvalidResponse)?;
        let rotated_refresh = body.refresh_token;
        let expected = IdJagExpectations {
            audience: self.resource_as_issuer(),
            client_id: self.resource_as_client_id(),
            resource: self.resource().as_str(),
            require_resource: true,
            idp_tenant,
            resource_tenant,
            time: JwtTimePolicy::new(policy.id_jag_lifetime, policy.clock_skew)
                .map_err(|_| EnterpriseResponseError::InvalidPolicy)?,
        };
        let assertion = verify_id_jag(compact.as_str(), keys, &expected, received_at)
            .map_err(|_| EnterpriseResponseError::AssertionRejected)?;
        let granted_scopes = requested_scopes
            .admit_id_jag_grant(body.scope.as_deref(), assertion.scope())
            .map_err(|_| EnterpriseResponseError::ScopeRejected)?;
        let effective_expires_at = bounded_expiry(
            received_at,
            body.expires_in,
            900,
            policy.id_jag_lifetime,
            Some(assertion.expires_at()),
        )?;
        Ok(EnterpriseResponseOutcome::Success {
            value: (
                EnterpriseIdJagResponse {
                    compact_assertion: compact,
                    assertion,
                    profile: self.clone(),
                    requested_scopes: requested_scopes.as_slice().to_vec(),
                    granted_scopes,
                    resource: self.resource().as_str().to_owned(),
                    received_at,
                    effective_expires_at,
                    policy,
                    used_basic: self.resource_as_authentication()
                        == EnterpriseClientAuthentication::ClientSecretBasic,
                },
                rotated_refresh,
            ),
            cache,
        })
    }
}

fn terminal<T>(
    body: wire::AdmittedBody,
    cache: EnterpriseCacheDiagnostics,
) -> Result<EnterpriseResponseOutcome<T>, EnterpriseResponseError> {
    match body {
        wire::AdmittedBody::Denied(denial) => {
            Ok(EnterpriseResponseOutcome::Denied { denial, cache })
        }
        wire::AdmittedBody::StepUp(seconds) => Ok(EnterpriseResponseOutcome::StepUpRequired {
            requirement: EnterpriseStepUpRequired {
                maximum_authentication_age: seconds.map(Duration::from_secs),
            },
            cache,
        }),
        wire::AdmittedBody::Success(_) => Err(EnterpriseResponseError::InvalidResponse),
    }
}

fn bounded_expiry(
    received_at: SystemTime,
    response_seconds: Option<u64>,
    maximum_seconds: u64,
    local_cap: Duration,
    signed_expiry: Option<SystemTime>,
) -> Result<SystemTime, EnterpriseResponseError> {
    if response_seconds.is_some_and(|seconds| seconds == 0 || seconds > maximum_seconds) {
        return Err(EnterpriseResponseError::InvalidLifetime);
    }
    let mut expires_at = received_at
        .checked_add(local_cap)
        .ok_or(EnterpriseResponseError::InvalidLifetime)?;
    if let Some(seconds) = response_seconds {
        expires_at = expires_at.min(
            received_at
                .checked_add(Duration::from_secs(seconds))
                .ok_or(EnterpriseResponseError::InvalidLifetime)?,
        );
    }
    if let Some(signed) = signed_expiry {
        expires_at = expires_at.min(signed);
    }
    if expires_at <= received_at {
        return Err(EnterpriseResponseError::InvalidLifetime);
    }
    Ok(expires_at)
}

// ============================================================================
// Sealed RFC 8693 + RFC 7523 Guarded HTTPS Exchange Driver (AUTHX-01..03)
// ============================================================================

const SUBJECT_TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const MAX_ENTERPRISE_CLIENT_SECRET_BYTES: usize = 4_096;
const MAX_ENTERPRISE_EXCHANGE_FORM_BYTES: usize = 32 * 1_024;
pub(super) const MAX_ENTERPRISE_EXCHANGE_RESPONSE_BYTES: usize = 64 * 1_024;

/// Bounded confidential client secret for one enterprise role (IdP or Resource AS).
///
/// Never echoes secret bytes in `Debug` or `Display` and zeroizes on drop.
pub struct EnterpriseClientSecret {
    value: SecretString,
}

impl EnterpriseClientSecret {
    /// Validates and wraps a bounded non-empty confidential client secret.
    pub fn try_new(value: impl Into<String>) -> Result<Self, EnterpriseExchangeError> {
        let value = SecretString::from_string(value.into());
        if value.is_empty()
            || value.len() > MAX_ENTERPRISE_CLIENT_SECRET_BYTES
            || value.as_bytes().iter().any(|b| *b < 0x20 || *b == 0x7f)
        {
            return Err(EnterpriseExchangeError::InvalidConfiguration);
        }
        Ok(Self { value })
    }

    pub(super) fn as_str(&self) -> &str {
        self.value.as_str()
    }
}

impl fmt::Debug for EnterpriseClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EnterpriseClientSecret([redacted])")
    }
}

/// Redacted failure surface for guarded enterprise token exchanges.
///
/// Never carries tokens, secrets, headers, endpoints, or peer response bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnterpriseExchangeError {
    InvalidConfiguration,
    InvalidEndpoint,
    InvalidPolicy,
    RuntimeUnavailable,
    ExchangeInProgress,
    Cancelled,
    TimedOut,
    TransportFailed,
    RedirectRefused,
    EvidenceMismatch,
    ReservationRejected,
    EncodingFailed,
    CodeFlowRejected(OidcCodeFlowError),
    ResponseRejected(EnterpriseResponseError),
    SubjectMappingRejected(EnterpriseIdentityError),
    CredentialRejected(EnterpriseCredentialError),
    AuthorizationPolicyRejected(EnterpriseHttpPolicyError),
    ReplayRejected(IdentityAssertionReplayError),
    CredentialBindingFailed,
}

impl fmt::Display for EnterpriseExchangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid enterprise exchange configuration")
            }
            Self::InvalidEndpoint => formatter.write_str("invalid enterprise token endpoint"),
            Self::InvalidPolicy => formatter.write_str("invalid enterprise exchange fetch policy"),
            Self::RuntimeUnavailable => formatter.write_str(
                "enterprise token exchange requires caller I/O, time, spawn and timer authority",
            ),
            Self::ExchangeInProgress => {
                formatter.write_str("enterprise token exchange is already in progress")
            }
            Self::Cancelled => formatter.write_str("enterprise token exchange was cancelled"),
            Self::TimedOut => {
                formatter.write_str("enterprise token exchange exceeded its deadline")
            }
            Self::TransportFailed => {
                formatter.write_str("enterprise guarded HTTPS token exchange failed")
            }
            Self::RedirectRefused => {
                formatter.write_str("enterprise token exchange refused HTTP redirect")
            }
            Self::EvidenceMismatch => {
                formatter.write_str("enterprise token exchange peer provenance did not match")
            }
            Self::ReservationRejected => {
                formatter.write_str("enterprise assertion reservation is no longer usable")
            }
            Self::EncodingFailed => {
                formatter.write_str("enterprise token exchange form encoding failed")
            }
            Self::CodeFlowRejected(error) => error.fmt(formatter),
            Self::ResponseRejected(error) => error.fmt(formatter),
            Self::SubjectMappingRejected(error) => error.fmt(formatter),
            Self::CredentialRejected(error) => error.fmt(formatter),
            Self::AuthorizationPolicyRejected(error) => error.fmt(formatter),
            Self::ReplayRejected(error) => error.fmt(formatter),
            Self::CredentialBindingFailed => {
                formatter.write_str("enterprise access token could not be bound to HTTPS resource")
            }
        }
    }
}

impl std::error::Error for EnterpriseExchangeError {}

/// The endpoint operation that produced an authorization outcome.
///
/// A denial or step-up result never automatically restarts that operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnterpriseAuthorizationStage {
    OidcCode,
    IdJag,
    AccessToken,
}

/// Independently admitted authorities for one protected code-to-HTTP flow.
///
/// Both credential providers must match their own issuer/client role and the
/// HTTP policy's current reviewed identity snapshot. The two key authorities
/// remain separate. `deadline` is a finite absolute caller-runtime deadline;
/// acquisition, replay reservation and all three POSTs share it without reset.
/// The original caller budget, metadata freshness, mapping review and provider
/// custody may impose earlier bounds.
///
/// This composes the existing protected components. It does not create a browser
/// adapter, qualify an external durable store or activate the full EMA profile.
pub struct EnterpriseHttpAuthorization<'a> {
    pub idp_credentials: &'a EnterpriseClientCredentialProvider,
    pub resource_as_credentials: &'a EnterpriseClientCredentialProvider,
    pub replay: &'a IdentityAssertionReplay,
    pub oidc_keys: &'a OidcVerificationKeys,
    pub id_jag_keys: &'a IdJagVerificationKeys,
    pub subject_mappings: &'a EnterpriseSubjectMappingTable,
    pub http_policy: &'a EnterpriseHttpPolicy,
    pub idp_tenant: TenantExpectation<'a>,
    pub resource_tenant: ResourceTenantExpectation<'a>,
    pub deadline: Time,
}

/// Independently admitted authorities for one protected SAML-to-HTTP flow.
///
/// Mirrors [`EnterpriseHttpAuthorization`] for the durably reserved SAML 2.0
/// branch: both confidential-client credential providers must match their own
/// issuer/client role and the HTTP policy's current reviewed SAML identity
/// snapshot, `id_jag_keys` must match the profile's IdP issuer/generation, and
/// `deadline` is a finite absolute caller-runtime deadline shared without reset
/// across replay reservation and both token exchanges.
///
/// Browser SSO / ACS acquisition remains the embedding's responsibility.
pub struct EnterpriseHttpSamlAuthorization<'a> {
    pub idp_credentials: &'a EnterpriseClientCredentialProvider,
    pub resource_as_credentials: &'a EnterpriseClientCredentialProvider,
    pub replay: &'a IdentityAssertionReplay,
    pub id_jag_keys: &'a IdJagVerificationKeys,
    pub subject_mappings: &'a EnterpriseSamlSubjectMappingTable,
    pub http_policy: &'a EnterpriseHttpPolicy,
    pub idp_tenant: TenantExpectation<'a>,
    pub resource_tenant: ResourceTenantExpectation<'a>,
    pub requested_scopes_override: Option<&'a RequestedEnterpriseScopeSet>,
    pub deadline: Time,
}

/// Independently admitted authorities for one protected SAML §0.6 refresh-to-HTTP flow.
///
/// Couples Stage 1b (`refresh_token -> ID-JAG`, with optional rotation) and Stage 2
/// (`ID-JAG -> Resource-AS access token`) into a single policy-bound
/// [`BoundBearerCredential`] under one single-flight permit, one finite caller
/// deadline, and live revocation checks across both credential providers, the HTTP
/// policy, and the SAML refresh-token family handle.
pub struct EnterpriseHttpSamlRefreshAuthorization<'a> {
    pub idp_credentials: &'a EnterpriseClientCredentialProvider,
    pub resource_as_credentials: &'a EnterpriseClientCredentialProvider,
    pub id_jag_keys: &'a IdJagVerificationKeys,
    pub subject_mappings: &'a EnterpriseSamlSubjectMappingTable,
    pub http_policy: &'a EnterpriseHttpPolicy,
    pub idp_tenant: TenantExpectation<'a>,
    pub resource_tenant: ResourceTenantExpectation<'a>,
    pub requested_scopes_override: Option<&'a RequestedEnterpriseScopeSet>,
    pub max_rotated_refresh_lifetime: Duration,
    pub deadline: Time,
}

/// Terminal result of [`EnterpriseExchangeDriver::authorize_http_saml_refresh_with_provider`].
///
/// `rotated_refresh_token` is populated only when both Stage 1b and Stage 2 succeed
/// (`EnterpriseResponseOutcome::Success`); any denial, step-up requirement, or
/// error drops and zeroizes any intermediate rotated token fail-closed.
pub struct EnterpriseHttpSamlRefreshAuthorizationOutcome {
    pub stage: EnterpriseAuthorizationStage,
    pub outcome: EnterpriseResponseOutcome<BoundBearerCredential>,
    pub rotated_refresh_token: Option<ReservedSamlRefreshTokenCustody>,
}

/// A usable policy-owned credential or the exact terminal interaction result.
///
/// Successful credentials require the enterprise extension declaration on each
/// MCP request. Denial and step-up preserve the existing redacted outcome and
/// identify the stage, without exposing intermediate assertions or secrets.
pub struct EnterpriseHttpAuthorizationOutcome {
    pub stage: EnterpriseAuthorizationStage,
    pub outcome: EnterpriseResponseOutcome<BoundBearerCredential>,
}

fn authorization_stage_value<T>(
    stage: EnterpriseAuthorizationStage,
    outcome: EnterpriseResponseOutcome<T>,
) -> Result<(T, EnterpriseCacheDiagnostics), Box<EnterpriseHttpAuthorizationOutcome>> {
    match outcome {
        EnterpriseResponseOutcome::Success { value, cache } => Ok((value, cache)),
        EnterpriseResponseOutcome::Denied { denial, cache } => {
            Err(Box::new(EnterpriseHttpAuthorizationOutcome {
                stage,
                outcome: EnterpriseResponseOutcome::Denied { denial, cache },
            }))
        }
        EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
            Err(Box::new(EnterpriseHttpAuthorizationOutcome {
                stage,
                outcome: EnterpriseResponseOutcome::StepUpRequired { requirement, cache },
            }))
        }
    }
}

/// Transport provenance recorded for one enterprise token-endpoint POST.
pub struct EnterpriseExchangeObservation {
    endpoint: String,
    provenance: GuardedHttpPeerProvenance,
}

impl EnterpriseExchangeObservation {
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    #[must_use]
    pub fn provenance(&self) -> &GuardedHttpPeerProvenance {
        &self.provenance
    }
}

impl fmt::Debug for EnterpriseExchangeObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnterpriseExchangeObservation")
            .finish_non_exhaustive()
    }
}

/// Exclusive ID-JAG returned by the guarded first-stage exchange after durable
/// identity-assertion reservation. A locally parsed response cannot construct
/// this owner. It has no Clone, raw-token getter, retry or unwrapping method.
/// Dropping it never releases the identity assertion's durable replay aliases.
pub struct EnterpriseExchangedIdJag {
    response: EnterpriseIdJagResponse,
    identity: VerifiedOidcIdToken,
    reservation: IdentityAssertionExchangeGuard,
    expires_at_monotonic: Instant,
}

impl EnterpriseExchangedIdJag {
    /// The protected browser/code origin retained through durable reservation.
    pub fn authorization_code_evidence(&self) -> Option<&OidcAuthorizationCodeAssertionEvidence> {
        self.reservation.authorization_code_evidence()
    }

    /// Original signed OIDC facts from the exact reserved assertion dispatched
    /// by stage one. No compact token, nonce or temporary access token survives.
    pub fn identity(&self) -> &VerifiedOidcIdToken {
        &self.identity
    }

    /// Borrows signed facts and admitted grant metadata without extracting the
    /// protected assertion or bypassing second-stage ownership.
    pub fn response(&self) -> &EnterpriseIdJagResponse {
        &self.response
    }

    pub fn granted_scopes(&self) -> &[String] {
        self.response.granted_scopes()
    }

    pub fn effective_expires_at(&self) -> SystemTime {
        self.response.effective_expires_at()
    }
}

/// The exact reviewed mapping used by the guarded resource-AS redemption.
///
/// This owner binds the two same-flow signed-token digests to one preexisting
/// local subject and the independently expected immutable snapshot. It cannot
/// create an account or convert into a principal. This local resolution is not
/// an external directory, deployment or browser attestation.
pub struct EnterpriseSubjectBinding {
    local_subject: LocalEnterpriseSubjectId,
    snapshot: EnterpriseIdentitySnapshotKey,
    oidc_digest: Sha256Digest,
    id_jag_digest: Sha256Digest,
    binding_digest: Sha256Digest,
    checked_at: SystemTime,
    expires_at: SystemTime,
}

impl EnterpriseSubjectBinding {
    pub fn local_subject(&self) -> &LocalEnterpriseSubjectId {
        &self.local_subject
    }

    pub fn snapshot(&self) -> &EnterpriseIdentitySnapshotKey {
        &self.snapshot
    }

    pub const fn oidc_digest(&self) -> Sha256Digest {
        self.oidc_digest
    }

    pub const fn id_jag_digest(&self) -> Sha256Digest {
        self.id_jag_digest
    }

    pub const fn binding_digest(&self) -> Sha256Digest {
        self.binding_digest
    }

    /// Earliest reviewed mapping, original identity and admitted ID-JAG expiry.
    /// The final credential cannot extend this bound.
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    fn check(&self, now: SystemTime) -> Result<(), EnterpriseExchangeError> {
        if now < self.checked_at || now >= self.expires_at {
            return Err(EnterpriseExchangeError::SubjectMappingRejected(
                EnterpriseIdentityError::TokenTimeInvalid,
            ));
        }
        Ok(())
    }
}

/// Admitted final enterprise access-token grant paired with its required
/// same-flow subject mapping and sealed resource-bound bearer conversion.
pub struct EnterpriseBoundAccessToken {
    response: EnterpriseAccessTokenResponse,
    profile: EnterpriseProfile,
    subject_binding: EnterpriseSubjectBinding,
    reservation: IdentityAssertionExchangeGuard,
    received_at: SystemTime,
    expires_at_monotonic: Instant,
}

impl EnterpriseBoundAccessToken {
    /// The original protected acquisition evidence retained through both POSTs.
    pub fn authorization_code_evidence(&self) -> Option<&OidcAuthorizationCodeAssertionEvidence> {
        self.reservation.authorization_code_evidence()
    }

    /// Inspects the admitted scope/resource/expiry metadata without exposing token bytes.
    #[must_use]
    pub fn response(&self) -> &EnterpriseAccessTokenResponse {
        &self.response
    }

    /// The reviewed mapping actually enforced before resource-AS dispatch.
    pub fn subject_binding(&self) -> &EnterpriseSubjectBinding {
        &self.subject_binding
    }

    /// Consumes an exchanged grant into a policy-owned native HTTP credential.
    /// The public HTTP builder stamps the exact enterprise declaration on
    /// discovery and every subsequent request. Raw request construction must
    /// supply that declaration itself or no credential can be attached.
    ///
    /// The complete exchange profile must equal the owner's current admitted
    /// overlay. Token and independently supplied metadata deadlines can only
    /// shorten the resulting lifetime. Policy rotation, revoke and owner drop
    /// invalidate every clone. The sealed exchange process/restore guard is
    /// retained and checked before subsequent use. This path requires the sealed
    /// protected browser/code origin and its exact identity snapshot; locally
    /// admitted assertions cannot activate the policy. External browser,
    /// identity and durable replay deployment qualification remain independent.
    pub fn into_http_credential(
        self,
        policy: &super::http::EnterpriseHttpPolicy,
        now_monotonic: Instant,
        received_at_wall: SystemTime,
    ) -> Result<BoundBearerCredential, super::http::EnterpriseHttpPolicyError> {
        use super::http::EnterpriseHttpPolicyError;

        policy.admit(&self.profile, self.subject_binding.snapshot())?;
        self.reservation
            .admit_credential_snapshot(Some(self.subject_binding.snapshot()))
            .map_err(|_| EnterpriseHttpPolicyError::CredentialUnavailable)?;
        let credential = self
            .into_guarded_bearer_credential(now_monotonic, received_at_wall)
            .map_err(|_| EnterpriseHttpPolicyError::CredentialUnavailable)?;
        let mut credential = credential
            .for_owner(policy.cancellation())
            .ok_or(EnterpriseHttpPolicyError::CredentialUnavailable)?;
        credential.expires_at = Some(
            credential
                .expires_at
                .ok_or(EnterpriseHttpPolicyError::CredentialUnavailable)?
                .min(policy.metadata_valid_until()),
        );
        credential.enterprise_request_binding = true;
        if credential.is_revoked()
            || credential
                .expires_at
                .is_none_or(|deadline| Instant::now() >= deadline)
        {
            return Err(EnterpriseHttpPolicyError::CredentialUnavailable);
        }
        Ok(credential)
    }

    /// Consumes this grant and binds it strictly to its exact HTTPS MCP resource
    /// with a monotonic deadline no later than the original response's deadline.
    /// A stale wall-clock sample cannot extend the grant or reset its lifetime.
    /// The exchange's process and restore guard stays attached to this credential
    /// and every clone, so later quarantine withholds future authorization headers.
    /// Use [`Self::into_http_credential`] to also bind the deployment policy and
    /// the request-local enterprise declaration.
    pub fn into_bound_bearer_credential(
        self,
        now_monotonic: Instant,
        received_at_wall: SystemTime,
    ) -> Result<BoundBearerCredential, EnterpriseExchangeError> {
        self.into_guarded_bearer_credential(now_monotonic, received_at_wall)
    }

    fn into_guarded_bearer_credential(
        self,
        now_monotonic: Instant,
        received_at_wall: SystemTime,
    ) -> Result<BoundBearerCredential, EnterpriseExchangeError> {
        self.reservation.check().map_err(map_reservation_error)?;
        if received_at_wall < self.received_at || Instant::now() >= self.expires_at_monotonic {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        self.subject_binding.check(received_at_wall)?;
        let ttl = self
            .response
            .expires_at
            .duration_since(received_at_wall)
            .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        if ttl.is_zero() {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        let deadline = now_monotonic
            .checked_add(ttl)
            .ok_or(EnterpriseExchangeError::CredentialBindingFailed)?
            .min(self.expires_at_monotonic);
        let resource = CanonicalHttpUrl::parse(self.response.resource())
            .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        let mut credential = BoundBearerCredential::bind_with_expiry(
            resource,
            self.response.access_token.as_str(),
            deadline,
        )
        .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        // Every public conversion retains the same sealed lineage. Attaching
        // this only in the policy-owned path lets the lower-level conversion
        // shed a later process/restore invalidation before cloning or dispatch.
        credential.enterprise_exchange_guard = Some(Arc::new(
            super::http::EnterpriseHttpGrantGuard::new(self.reservation),
        ));
        Ok(credential)
    }
}

impl fmt::Debug for EnterpriseBoundAccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnterpriseBoundAccessToken")
            .field("resource", &self.response.resource())
            .field("granted_scopes", &self.response.granted_scopes())
            .finish_non_exhaustive()
    }
}

/// Same-flow SAML and ID-JAG facts retaining the completed durable reservation.
/// Only the reserved SAML driver can construct this owner; a locally admitted
/// stage-one response cannot be substituted into guarded resource-AS redemption.
pub struct ReservedSamlExchangedIdJag {
    response: SamlExchangedIdJag,
    reservation: IdentityAssertionExchangeGuard,
    expires_at_monotonic: Instant,
}

impl ReservedSamlExchangedIdJag {
    pub fn response(&self) -> &SamlExchangedIdJag {
        &self.response
    }
    pub fn saml_identity(&self) -> &NormalizedEnterpriseIdentity {
        self.response.saml_identity()
    }
    pub fn granted_scopes(&self) -> &[String] {
        self.response.id_jag().granted_scopes()
    }
    pub fn effective_expires_at(&self) -> SystemTime {
        self.response
            .id_jag()
            .effective_expires_at()
            .min(self.response.saml_effective_expires_at())
    }
}

/// Durably reserved SAML refresh-token custody owner (`COMPREHENSIVE_PLAN` §0.6).
///
/// Couples a zeroizing [`super::saml::SamlRefreshTokenCustody`] with the
/// durable replay/restore [`IdentityAssertionExchangeGuard`] from
/// [`super::replay::IdentityAssertionReplay::reserve_saml`]. Consumed one-use by
/// [`EnterpriseExchangeDriver::exchange_saml_refresh_token_for_id_jag_with_provider`].
pub struct ReservedSamlRefreshTokenCustody {
    custody: super::saml::SamlRefreshTokenCustody,
    reservation: IdentityAssertionExchangeGuard,
    expires_at_monotonic: Instant,
}

impl ReservedSamlRefreshTokenCustody {
    #[must_use]
    pub const fn custody(&self) -> &super::saml::SamlRefreshTokenCustody {
        &self.custody
    }

    #[must_use]
    pub fn revocation_handle(&self) -> super::saml::SamlRefreshTokenRevocationHandle {
        self.custody.revocation_handle()
    }

    pub fn revoke(&self) {
        self.custody.revoke();
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.custody.is_revoked()
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.custody.generation()
    }

    #[must_use]
    pub fn remaining_rotations(&self) -> u32 {
        self.custody.remaining_rotations()
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.custody.expires_at()
    }

    #[must_use]
    pub const fn saml_identity(&self) -> &NormalizedEnterpriseIdentity {
        self.custody.saml_identity()
    }

    #[must_use]
    pub fn granted_scopes(&self) -> &[String] {
        self.custody.granted_scopes()
    }
}

impl fmt::Debug for ReservedSamlRefreshTokenCustody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReservedSamlRefreshTokenCustody")
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

/// Stage 1b result from [`EnterpriseExchangeDriver::exchange_saml_refresh_token_for_id_jag_with_provider`]:
/// a durably reserved [`ReservedSamlExchangedIdJag`] ready for Stage 2
/// Resource-AS redemption, paired with any rotated [`ReservedSamlRefreshTokenCustody`].
pub struct ReservedSamlRefreshedIdJag {
    id_jag: ReservedSamlExchangedIdJag,
    rotated_refresh_token: Option<ReservedSamlRefreshTokenCustody>,
}

impl ReservedSamlRefreshedIdJag {
    #[must_use]
    pub const fn id_jag(&self) -> &ReservedSamlExchangedIdJag {
        &self.id_jag
    }

    #[must_use]
    pub const fn rotated_refresh_token(&self) -> Option<&ReservedSamlRefreshTokenCustody> {
        self.rotated_refresh_token.as_ref()
    }

    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        ReservedSamlExchangedIdJag,
        Option<ReservedSamlRefreshTokenCustody>,
    ) {
        (self.id_jag, self.rotated_refresh_token)
    }
}

/// Explicit reviewed binding between one SAML identity and its resource-side
/// IdP subject. The branch, issuer, tenant and NameID format remain observable;
/// no email or equal-subject inference joins this identity to the OIDC branch.
pub struct EnterpriseSamlSubjectBinding {
    identity: NormalizedEnterpriseIdentity,
    name_id_format: Option<String>,
    local_subject: LocalEnterpriseSubjectId,
    snapshot: EnterpriseIdentitySnapshotKey,
    saml_digest: Sha256Digest,
    id_jag_digest: Sha256Digest,
    binding_digest: Sha256Digest,
    checked_at: SystemTime,
    expires_at: SystemTime,
}

impl EnterpriseSamlSubjectBinding {
    pub fn identity(&self) -> &NormalizedEnterpriseIdentity {
        &self.identity
    }
    pub fn name_id_format(&self) -> Option<&str> {
        self.name_id_format.as_deref()
    }
    pub fn local_subject(&self) -> &LocalEnterpriseSubjectId {
        &self.local_subject
    }
    pub fn snapshot(&self) -> &EnterpriseIdentitySnapshotKey {
        &self.snapshot
    }
    pub const fn saml_digest(&self) -> Sha256Digest {
        self.saml_digest
    }
    pub const fn id_jag_digest(&self) -> Sha256Digest {
        self.id_jag_digest
    }
    pub const fn binding_digest(&self) -> Sha256Digest {
        self.binding_digest
    }
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    fn check(&self, now: SystemTime) -> Result<(), EnterpriseExchangeError> {
        if now < self.checked_at || now >= self.expires_at {
            return Err(EnterpriseExchangeError::SubjectMappingRejected(
                EnterpriseIdentityError::TokenTimeInvalid,
            ));
        }
        Ok(())
    }
}

/// Final resource-bound bearer grant from the durably reserved SAML branch.
/// Its explicit HTTP-policy conversion retains the durable reservation and
/// reviewed SAML identity. Browser SSO/ACS acquisition remains a separate
/// capability; this owner does not manufacture OIDC origin evidence.
pub struct EnterpriseSamlBoundAccessToken {
    response: EnterpriseAccessTokenResponse,
    profile: EnterpriseProfile,
    subject_binding: EnterpriseSamlSubjectBinding,
    reservation: IdentityAssertionExchangeGuard,
    received_at: SystemTime,
    expires_at_monotonic: Instant,
}

impl EnterpriseSamlBoundAccessToken {
    pub fn response(&self) -> &EnterpriseAccessTokenResponse {
        &self.response
    }
    pub fn profile(&self) -> &EnterpriseProfile {
        &self.profile
    }
    pub fn subject_binding(&self) -> &EnterpriseSamlSubjectBinding {
        &self.subject_binding
    }

    /// Consumes this durably reserved SAML grant into a policy-owned credential
    /// for [`crate::ClientBuilder::http_bearer_credential`]. The policy must name
    /// the exact exchange profile and independently selected SAML mapping
    /// snapshot; an OIDC snapshot cannot substitute for that mapping.
    ///
    /// Every clone retains both the live process/restore guard and the policy
    /// owner. Revocation, replacement, owner drop, or restore quarantine prevents
    /// subsequent authorization. Metadata deadlines can only shorten the
    /// original grant lifetime. The native HTTP builder adds the exact enterprise
    /// declaration to discovery and subsequent requests; raw requests must carry
    /// that declaration themselves.
    ///
    /// This binds an already exchanged grant to a local deployment policy. It
    /// does not attest browser SSO/ACS acquisition, protected SAML credential
    /// custody, or end-to-end Enterprise-Managed Authorization readiness.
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

    /// Binds the token to the exact HTTPS MCP resource and the earliest signed,
    /// metadata, authentication-age, review, and original monotonic deadline.
    /// Every clone retains the live process and restore guard. Use
    /// [`Self::into_http_credential`] to also bind deployment policy revocation,
    /// metadata freshness, and the request-local enterprise declaration.
    pub fn into_bound_bearer_credential(
        self,
        now_monotonic: Instant,
        received_at_wall: SystemTime,
    ) -> Result<BoundBearerCredential, EnterpriseExchangeError> {
        self.reservation.check().map_err(map_reservation_error)?;
        if received_at_wall < self.received_at || Instant::now() >= self.expires_at_monotonic {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        self.subject_binding.check(received_at_wall)?;
        let ttl = self
            .response
            .expires_at
            .duration_since(received_at_wall)
            .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        if ttl.is_zero() {
            return Err(EnterpriseExchangeError::CredentialBindingFailed);
        }
        let deadline = now_monotonic
            .checked_add(ttl)
            .ok_or(EnterpriseExchangeError::CredentialBindingFailed)?
            .min(self.expires_at_monotonic);
        let resource = CanonicalHttpUrl::parse(self.response.resource())
            .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        let mut credential = BoundBearerCredential::bind_with_expiry(
            resource,
            self.response.access_token.as_str(),
            deadline,
        )
        .map_err(|_| EnterpriseExchangeError::CredentialBindingFailed)?;
        credential.enterprise_exchange_guard = Some(Arc::new(
            super::http::EnterpriseHttpGrantGuard::new(self.reservation),
        ));
        Ok(credential)
    }
}

impl fmt::Debug for EnterpriseSamlBoundAccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnterpriseSamlBoundAccessToken")
            .finish_non_exhaustive()
    }
}

struct ExchangeDriverInner {
    profile: EnterpriseProfile,
    idp_token_url: GuardedHttpsUrl,
    resource_as_token_url: GuardedHttpsUrl,
    fetcher: GuardedHttpFetcher,
    response_policy: EnterpriseResponsePolicy,
    busy: Arc<AtomicBool>,
    #[cfg(test)]
    test_post: Option<Arc<dyn tests::ExchangePoster>>,
}

/// Sealed guarded-HTTPS driver redeeming an OIDC code grant and executing the
/// two-stage Enterprise-Managed Authorization token exchange:
///
/// 1. OIDC authorization-code redemption consumes [`OidcCodeGrant`] and produces
///    a nonce-bound, signature-verified [`EnterpriseIdentityAssertion`]. The
///    caller must reserve that assertion through the separate replay boundary
///    before it can enter the two-stage exchange.
/// 2. RFC 8693 (`token-exchange`) at the IdP token endpoint consumes
///    `ReservedIdentityAssertion` and produces `EnterpriseExchangedIdJag`.
/// 3. RFC 7523 (`jwt-bearer`) at the Resource AS token endpoint consumes
///    `EnterpriseExchangedIdJag` only after its original OIDC identity and
///    returned ID-JAG match a preexisting row in the expected reviewed identity
///    snapshot, then produces `EnterpriseBoundAccessToken`.
///
/// [`Self::authorize_http_with_provider`] composes those protected operations,
/// including the mandatory replay reservation, into a policy-owned HTTP
/// credential under one finite caller deadline.
///
/// Enforces single-flight execution, bounded deadlines, zero HTTP redirects,
/// strict peer provenance verification, exact per-role client authentication
/// (`client_secret_basic` vs `client_secret_post`), real RS256 ID-JAG signature
/// verification, and scope/resource/expiry clamping without exposing compact
/// assertions externally.
///
/// Request fields and completed HTTP response allocations stay in zeroizing
/// transport owners through rejection, cancellation and response verification.
/// The native HTTP codec and TLS stack's private transient buffers remain
/// outside that limited ownership guarantee.
///
/// This is a transport component, not complete EMA activation. Protected
/// entry points require and preserve native browser/code evidence; explicit
/// local-secret APIs do not promote local correlation into that authority.
/// Store durability, credential and browser adapter qualification, distinct
/// assertion recovery and deployment identity remain independent boundaries.
#[derive(Clone)]
pub struct EnterpriseExchangeDriver {
    inner: Arc<ExchangeDriverInner>,
}

impl EnterpriseExchangeDriver {
    /// Freezes one admitted [`EnterpriseProfile`], [`GuardedHttpFetcher`], and
    /// [`EnterpriseResponsePolicy`]. Performs no network I/O.
    pub fn new(
        profile: EnterpriseProfile,
        fetcher: GuardedHttpFetcher,
        response_policy: EnterpriseResponsePolicy,
    ) -> Result<Self, EnterpriseExchangeError> {
        if fetcher.policy().response_body_bytes() > MAX_ENTERPRISE_EXCHANGE_RESPONSE_BYTES
            || fetcher.policy().deadline() > Duration::from_secs(30)
        {
            return Err(EnterpriseExchangeError::InvalidPolicy);
        }
        let idp_token_url = GuardedHttpsUrl::parse(profile.idp_token_endpoint())
            .map_err(|_| EnterpriseExchangeError::InvalidEndpoint)?;
        let resource_as_token_url = GuardedHttpsUrl::parse(profile.resource_as_token_endpoint())
            .map_err(|_| EnterpriseExchangeError::InvalidEndpoint)?;
        Ok(Self {
            inner: Arc::new(ExchangeDriverInner {
                profile,
                idp_token_url,
                resource_as_token_url,
                fetcher,
                response_policy,
                busy: Arc::new(AtomicBool::new(false)),
                #[cfg(test)]
                test_post: None,
            }),
        })
    }

    #[must_use]
    pub fn profile(&self) -> &EnterpriseProfile {
        &self.inner.profile
    }

    /// Completes protected OIDC code redemption, durable assertion reservation,
    /// ID-JAG exchange and resource-AS redemption under one original deadline.
    ///
    /// The code must come from the persisted browser/callback flow. A local
    /// raw grant cannot manufacture that custody. Policy, snapshot, both
    /// role-bound providers and both verification-key generations are admitted
    /// before any credential read or code claim. Their original authority stays
    /// live at each acquisition, serialization and dispatch boundary, including
    /// provider futures that return immediately after revocation or expiry.
    ///
    /// One single-flight permit covers the whole operation. Every stage uses a
    /// fresh elapsed wall-clock sample while retaining the original runtime
    /// deadline and earlier input bounds. Denial, step-up, cancellation and
    /// ambiguous dispatch stop the flow; consumed codes and replay aliases are
    /// never released or retried. A successful bearer retains source custody,
    /// reviewed mapping, resource/scope limits and the HTTP policy's revocation.
    ///
    /// Browser interaction and external provider qualification remain the
    /// embedding's responsibility. This method cannot establish them from raw
    /// tokens, caller correlation values or successful HTTP responses.
    pub async fn authorize_http_with_provider(
        &self,
        cx: &Cx,
        grant: OidcCodeGrant,
        authorization: EnterpriseHttpAuthorization<'_>,
        received_at: SystemTime,
    ) -> Result<EnterpriseHttpAuthorizationOutcome, EnterpriseExchangeError> {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let snapshot = authorization.http_policy.identity_snapshot();
        if authorization.deadline == Time::MAX {
            return Err(EnterpriseExchangeError::InvalidConfiguration);
        }
        authorization
            .http_policy
            .admit(profile, authorization.subject_mappings.snapshot())
            .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
        if grant.persistent_revision().is_none()
            || grant.browser_launch_receipt_digest().is_none()
            || grant.authorization_callback_receipt_digest().is_none()
        {
            return Err(EnterpriseExchangeError::CodeFlowRejected(
                OidcCodeFlowError::PersistentCustodyUnavailable,
            ));
        }
        grant
            .admit_credential_snapshot(Some(snapshot))
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        grant.admit_token_request(
            profile,
            self.inner.response_policy,
            authorization.oidc_keys,
            clock.wall_now()?,
        )?;
        if authorization.id_jag_keys.issuer() != profile.idp_issuer()
            || authorization.id_jag_keys.generation() != profile.id_jag_key_generation()
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        let idp = authorization
            .idp_credentials
            .select(profile, snapshot, EnterpriseCredentialRole::Idp)
            .map_err(EnterpriseExchangeError::CredentialRejected)?;
        let resource_as = authorization
            .resource_as_credentials
            .select(
                profile,
                snapshot,
                EnterpriseCredentialRole::ResourceAuthorizationServer,
            )
            .map_err(EnterpriseExchangeError::CredentialRejected)?;
        let idp_provenance = idp.provenance();
        let resource_as_provenance = resource_as.provenance();
        let remaining = authorization
            .deadline
            .as_nanos()
            .checked_sub(clock.runtime.as_nanos())
            .filter(|remaining| *remaining != 0)
            .ok_or(EnterpriseExchangeError::TimedOut)?;
        let timeout = Duration::from_nanos(remaining);
        let input_deadline = clock
            .monotonic
            .checked_add(timeout)
            .ok_or(EnterpriseExchangeError::InvalidPolicy)?
            .min(authorization.http_policy.metadata_valid_until())
            .min(authorization.subject_mappings.review_deadline());
        let deadline = ExchangeDeadline::new(&admitted, &clock, input_deadline, timeout)?
            .cap_until(&admitted, idp.valid_until())?
            .cap_until(&admitted, resource_as.valid_until())?;
        let permit = Arc::new(ExchangePermit::acquire(Arc::clone(&self.inner.busy))?);
        let check_authority = || {
            deadline.check(&admitted)?;
            authorization
                .http_policy
                .admit(profile, authorization.subject_mappings.snapshot())
                .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
            idp.check()
                .map_err(EnterpriseExchangeError::CredentialRejected)?;
            resource_as
                .check()
                .map_err(EnterpriseExchangeError::CredentialRejected)
        };
        let idp_credentials = || ExchangeCredentials::ProtectedFlow {
            provider: authorization.idp_credentials,
            expected_snapshot: snapshot,
            original: &idp_provenance,
            permit: &permit,
            deadline,
            authority: &check_authority,
        };
        let revoked = async {
            let mut policy = std::pin::pin!(authorization.http_policy.cancellation().cancelled());
            let mut idp = std::pin::pin!(idp.revoked());
            let mut resource_as = std::pin::pin!(resource_as.revoked());
            poll_fn(|task| {
                if policy.as_mut().poll(task).is_ready()
                    || idp.as_mut().poll(task).is_ready()
                    || resource_as.as_mut().poll(task).is_ready()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        };
        Box::pin(deadline.run_with_credential(
            &admitted,
            async {
                let (outcome, _) = self
                    .exchange_oidc_code_using(
                        &admitted,
                        grant,
                        idp_credentials(),
                        authorization.oidc_keys,
                        clock.wall_now()?,
                    )
                    .await?;
                check_authority()?;
                let assertion = match authorization_stage_value(
                    EnterpriseAuthorizationStage::OidcCode,
                    outcome,
                ) {
                    Ok((assertion, _)) => assertion,
                    Err(terminal) => return Ok(*terminal),
                };
                let flow = assertion
                    .authorization_code_evidence()
                    .ok_or(EnterpriseExchangeError::CodeFlowRejected(
                        OidcCodeFlowError::PersistentCustodyUnavailable,
                    ))?
                    .flow_evidence();
                let reserved = authorization
                    .replay
                    .reserve(
                        &admitted,
                        profile,
                        assertion,
                        flow,
                        clock.wall_now()?,
                        deadline.runtime,
                    )
                    .await
                    .map_err(EnterpriseExchangeError::ReplayRejected)?;
                check_authority()?;
                let (outcome, _) = self
                    .exchange_identity_using(
                        &admitted,
                        reserved,
                        idp_credentials(),
                        authorization.id_jag_keys,
                        authorization.idp_tenant,
                        authorization.resource_tenant,
                        clock.wall_now()?,
                    )
                    .await?;
                check_authority()?;
                let exchanged =
                    match authorization_stage_value(EnterpriseAuthorizationStage::IdJag, outcome) {
                        Ok((exchanged, _)) => exchanged,
                        Err(terminal) => return Ok(*terminal),
                    };
                let (outcome, _) = self
                    .exchange_id_jag_using(
                        &admitted,
                        exchanged,
                        authorization.subject_mappings,
                        snapshot,
                        ExchangeCredentials::ProtectedFlow {
                            provider: authorization.resource_as_credentials,
                            expected_snapshot: snapshot,
                            original: &resource_as_provenance,
                            permit: &permit,
                            deadline,
                            authority: &check_authority,
                        },
                        clock.wall_now()?,
                    )
                    .await?;
                check_authority()?;
                let (access, cache) = match authorization_stage_value(
                    EnterpriseAuthorizationStage::AccessToken,
                    outcome,
                ) {
                    Ok(success) => success,
                    Err(terminal) => return Ok(*terminal),
                };
                let value = access
                    .into_http_credential(
                        authorization.http_policy,
                        Instant::now(),
                        clock.wall_now()?,
                    )
                    .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
                check_authority()?;
                Ok(EnterpriseHttpAuthorizationOutcome {
                    stage: EnterpriseAuthorizationStage::AccessToken,
                    outcome: EnterpriseResponseOutcome::Success { value, cache },
                })
            },
            revoked,
            &check_authority,
        ))
        .await
    }

    /// Completes durable SAML replay reservation, Stage 1 RFC 8693 ID-JAG
    /// exchange, Stage 2 RFC 7523 Resource-AS redemption, and
    /// [`EnterpriseHttpPolicy`] binding under one original deadline using
    /// protected [`EnterpriseClientCredentialProvider`] custody (`bd-043ft`).
    ///
    /// Policy, reviewed SAML identity snapshot, assertion/metadata freshness,
    /// tenancy, both role-bound credential providers, and ID-JAG key generation
    /// are admitted BEFORE any credential read, replay write, or HTTP dispatch.
    /// Revocation or rotation of either credential provider or the HTTP policy
    /// fails closed with zero token release. One single-flight permit covers
    /// the whole flow; consumed replay tombstones are never rolled back.
    ///
    /// Browser SSO / ACS acquisition remains the embedding's responsibility.
    pub async fn authorize_http_saml_with_provider(
        &self,
        cx: &Cx,
        grant: super::saml::VerifiedSamlAssertionGrant,
        flow: super::replay::IdentityAssertionFlowEvidence,
        authorization: EnterpriseHttpSamlAuthorization<'_>,
        received_at: SystemTime,
    ) -> Result<EnterpriseHttpAuthorizationOutcome, EnterpriseExchangeError> {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let snapshot = authorization.http_policy.identity_snapshot();
        if authorization.deadline == Time::MAX {
            return Err(EnterpriseExchangeError::InvalidConfiguration);
        }
        authorization
            .http_policy
            .admit(profile, authorization.subject_mappings.snapshot())
            .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
        if grant.profile() != profile
            || grant.response_policy() != self.inner.response_policy
            || authorization.id_jag_keys.issuer() != profile.idp_issuer()
            || authorization.id_jag_keys.generation() != profile.id_jag_key_generation()
            || !matches_tenant(grant.identity().tenant(), authorization.idp_tenant)
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        if let Some(override_scopes) = authorization.requested_scopes_override {
            let allowed = profile.requested_scopes().as_slice();
            if (!allowed.is_empty() && override_scopes.as_slice().is_empty())
                || !override_scopes
                    .as_slice()
                    .iter()
                    .all(|scope| allowed.contains(scope))
            {
                return Err(EnterpriseExchangeError::InvalidPolicy);
            }
        }
        let idp = authorization
            .idp_credentials
            .select(profile, snapshot, EnterpriseCredentialRole::Idp)
            .map_err(EnterpriseExchangeError::CredentialRejected)?;
        let resource_as = authorization
            .resource_as_credentials
            .select(
                profile,
                snapshot,
                EnterpriseCredentialRole::ResourceAuthorizationServer,
            )
            .map_err(EnterpriseExchangeError::CredentialRejected)?;
        let idp_provenance = idp.provenance();
        let resource_as_provenance = resource_as.provenance();
        let remaining = authorization
            .deadline
            .as_nanos()
            .checked_sub(clock.runtime.as_nanos())
            .filter(|remaining| *remaining != 0)
            .ok_or(EnterpriseExchangeError::TimedOut)?;
        let timeout = Duration::from_nanos(remaining);
        let mut input_deadline = clock
            .monotonic
            .checked_add(timeout)
            .ok_or(EnterpriseExchangeError::InvalidPolicy)?
            .min(authorization.http_policy.metadata_valid_until())
            .min(authorization.subject_mappings.review_deadline())
            .min(clock.deadline(grant.effective_expires_at())?);
        if let Some(md_exp) = grant.metadata_valid_until() {
            input_deadline = input_deadline.min(clock.deadline(md_exp)?);
        }
        let deadline = ExchangeDeadline::new(&admitted, &clock, input_deadline, timeout)?
            .cap_until(&admitted, idp.valid_until())?
            .cap_until(&admitted, resource_as.valid_until())?;
        let permit = Arc::new(ExchangePermit::acquire(Arc::clone(&self.inner.busy))?);
        let check_authority = || {
            deadline.check(&admitted)?;
            authorization
                .http_policy
                .admit(profile, authorization.subject_mappings.snapshot())
                .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
            idp.check()
                .map_err(EnterpriseExchangeError::CredentialRejected)?;
            resource_as
                .check()
                .map_err(EnterpriseExchangeError::CredentialRejected)
        };
        let revoked = async {
            let mut policy = std::pin::pin!(authorization.http_policy.cancellation().cancelled());
            let mut idp = std::pin::pin!(idp.revoked());
            let mut resource_as = std::pin::pin!(resource_as.revoked());
            poll_fn(|task| {
                if policy.as_mut().poll(task).is_ready()
                    || idp.as_mut().poll(task).is_ready()
                    || resource_as.as_mut().poll(task).is_ready()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        };
        Box::pin(deadline.run_with_credential(
            &admitted,
            async {
                let reserved = authorization
                    .replay
                    .reserve_saml(
                        &admitted,
                        profile,
                        grant,
                        flow,
                        clock.wall_now()?,
                        deadline.runtime,
                    )
                    .await
                    .map_err(EnterpriseExchangeError::ReplayRejected)?;
                check_authority()?;
                let (outcome, _) = Box::pin(self.exchange_reserved_saml_grant_using(
                    &admitted,
                    reserved,
                    ExchangeCredentials::ProtectedFlow {
                        provider: authorization.idp_credentials,
                        expected_snapshot: snapshot,
                        original: &idp_provenance,
                        permit: &permit,
                        deadline,
                        authority: &check_authority,
                    },
                    authorization.id_jag_keys,
                    authorization.idp_tenant,
                    authorization.resource_tenant,
                    authorization.requested_scopes_override,
                    clock.wall_now()?,
                ))
                .await?;
                check_authority()?;
                let exchanged =
                    match authorization_stage_value(EnterpriseAuthorizationStage::IdJag, outcome) {
                        Ok((exchanged, _)) => exchanged,
                        Err(terminal) => return Ok(*terminal),
                    };
                let (outcome, _) = Box::pin(self.exchange_reserved_saml_id_jag_using(
                    &admitted,
                    exchanged,
                    authorization.subject_mappings,
                    snapshot,
                    ExchangeCredentials::ProtectedFlow {
                        provider: authorization.resource_as_credentials,
                        expected_snapshot: snapshot,
                        original: &resource_as_provenance,
                        permit: &permit,
                        deadline,
                        authority: &check_authority,
                    },
                    clock.wall_now()?,
                ))
                .await?;
                check_authority()?;
                let (access, cache) = match authorization_stage_value(
                    EnterpriseAuthorizationStage::AccessToken,
                    outcome,
                ) {
                    Ok(success) => success,
                    Err(terminal) => return Ok(*terminal),
                };
                let value = access
                    .into_http_credential(
                        authorization.http_policy,
                        Instant::now(),
                        clock.wall_now()?,
                    )
                    .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
                check_authority()?;
                Ok(EnterpriseHttpAuthorizationOutcome {
                    stage: EnterpriseAuthorizationStage::AccessToken,
                    outcome: EnterpriseResponseOutcome::Success { value, cache },
                })
            },
            revoked,
            &check_authority,
        ))
        .await
    }

    /// Completes Stage 1b (`COMPREHENSIVE_PLAN` §0.6 `refresh_token -> ID-JAG`
    /// with optional rotation), Stage 2 (`ID-JAG -> Resource-AS access token`),
    /// and [`EnterpriseHttpPolicy`] binding under one original deadline and one
    /// single-flight permit using protected [`EnterpriseClientCredentialProvider`]
    /// custody.
    ///
    /// Policy, refresh-token revocation/expiry/scope bounds, durable reservation
    /// quarantine, both role-bound credential providers, and ID-JAG key generation
    /// are admitted BEFORE any credential read or HTTP dispatch. Revocation or
    /// rotation of either credential provider, the HTTP policy, or the refresh-token
    /// family fails closed with zero token release. On Stage 1b `invalid_grant`,
    /// family revocation propagates to `SamlRefreshTokenRevocationHandle` while
    /// preserving the typed `Denied` outcome. Any non-`Success` outcome drops and
    /// zeroizes any rotated refresh token.
    pub async fn authorize_http_saml_refresh_with_provider(
        &self,
        cx: &Cx,
        reserved_refresh: ReservedSamlRefreshTokenCustody,
        authorization: EnterpriseHttpSamlRefreshAuthorization<'_>,
        received_at: SystemTime,
    ) -> Result<EnterpriseHttpSamlRefreshAuthorizationOutcome, EnterpriseExchangeError> {
        if authorization.max_rotated_refresh_lifetime < Duration::from_secs(1)
            || authorization.max_rotated_refresh_lifetime
                > super::saml::MAX_SAML_REFRESH_TOKEN_LIFETIME
            || authorization.deadline == Time::MAX
        {
            return Err(EnterpriseExchangeError::InvalidConfiguration);
        }
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let snapshot = authorization.http_policy.identity_snapshot();
        authorization
            .http_policy
            .admit(profile, authorization.subject_mappings.snapshot())
            .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
        let revocation_handle = reserved_refresh.revocation_handle();
        if revocation_handle.is_revoked() {
            return Err(EnterpriseExchangeError::ReservationRejected);
        }
        reserved_refresh
            .reservation
            .admit_credential_snapshot(None)
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        reserved_refresh
            .reservation
            .check()
            .map_err(map_reservation_error)?;
        if Instant::now() >= reserved_refresh.expires_at_monotonic {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        if reserved_refresh.custody.profile() != profile
            || reserved_refresh.custody.response_policy() != self.inner.response_policy
            || authorization.id_jag_keys.issuer() != profile.idp_issuer()
            || authorization.id_jag_keys.generation() != profile.id_jag_key_generation()
            || !matches_tenant(
                reserved_refresh.custody.saml_identity().tenant(),
                authorization.idp_tenant,
            )
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        if let Some(override_scopes) = authorization.requested_scopes_override {
            let allowed = reserved_refresh.custody.granted_scopes();
            if (!allowed.is_empty() && override_scopes.as_slice().is_empty())
                || !override_scopes
                    .as_slice()
                    .iter()
                    .all(|scope| allowed.contains(scope))
            {
                return Err(EnterpriseExchangeError::InvalidPolicy);
            }
        }
        let idp = authorization
            .idp_credentials
            .select(profile, snapshot, EnterpriseCredentialRole::Idp)
            .map_err(EnterpriseExchangeError::CredentialRejected)?;
        let resource_as = authorization
            .resource_as_credentials
            .select(
                profile,
                snapshot,
                EnterpriseCredentialRole::ResourceAuthorizationServer,
            )
            .map_err(EnterpriseExchangeError::CredentialRejected)?;
        let idp_provenance = idp.provenance();
        let resource_as_provenance = resource_as.provenance();
        let remaining = authorization
            .deadline
            .as_nanos()
            .checked_sub(clock.runtime.as_nanos())
            .filter(|remaining| *remaining != 0)
            .ok_or(EnterpriseExchangeError::TimedOut)?;
        let timeout = Duration::from_nanos(remaining);
        let mut input_deadline = clock
            .monotonic
            .checked_add(timeout)
            .ok_or(EnterpriseExchangeError::InvalidPolicy)?
            .min(authorization.http_policy.metadata_valid_until())
            .min(authorization.subject_mappings.review_deadline())
            .min(clock.deadline(reserved_refresh.custody.expires_at())?)
            .min(reserved_refresh.expires_at_monotonic)
            .min(reserved_refresh.reservation.identity_deadline());
        if let Some(md_exp) = reserved_refresh.custody.metadata_valid_until() {
            input_deadline = input_deadline.min(clock.deadline(md_exp)?);
        }
        let deadline = ExchangeDeadline::new(&admitted, &clock, input_deadline, timeout)?
            .cap_until(&admitted, idp.valid_until())?
            .cap_until(&admitted, resource_as.valid_until())?;
        let permit = Arc::new(ExchangePermit::acquire(Arc::clone(&self.inner.busy))?);
        let check_authority = || {
            if revocation_handle.is_externally_revoked() {
                return Err(EnterpriseExchangeError::ReservationRejected);
            }
            deadline.check(&admitted)?;
            authorization
                .http_policy
                .admit(profile, authorization.subject_mappings.snapshot())
                .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
            idp.check()
                .map_err(EnterpriseExchangeError::CredentialRejected)?;
            resource_as
                .check()
                .map_err(EnterpriseExchangeError::CredentialRejected)
        };
        let check_stage2_authority = || {
            if revocation_handle.is_revoked() {
                return Err(EnterpriseExchangeError::ReservationRejected);
            }
            check_authority()
        };
        let revoked = async {
            let mut policy = std::pin::pin!(authorization.http_policy.cancellation().cancelled());
            let mut idp = std::pin::pin!(idp.revoked());
            let mut resource_as = std::pin::pin!(resource_as.revoked());
            let mut family = std::pin::pin!(revocation_handle.externally_revoked());
            poll_fn(|task| {
                if policy.as_mut().poll(task).is_ready()
                    || idp.as_mut().poll(task).is_ready()
                    || resource_as.as_mut().poll(task).is_ready()
                    || family.as_mut().poll(task).is_ready()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        };
        Box::pin(deadline.run_with_credential(
            &admitted,
            async {
                let (outcome, _) = Box::pin(self.exchange_saml_refresh_token_using(
                    &admitted,
                    reserved_refresh,
                    ExchangeCredentials::ProtectedFlow {
                        provider: authorization.idp_credentials,
                        expected_snapshot: snapshot,
                        original: &idp_provenance,
                        permit: &permit,
                        deadline,
                        authority: &check_authority,
                    },
                    authorization.id_jag_keys,
                    authorization.idp_tenant,
                    authorization.resource_tenant,
                    authorization.requested_scopes_override,
                    authorization.max_rotated_refresh_lifetime,
                    clock.wall_now()?,
                ))
                .await?;
                check_authority()?;
                let refreshed = match outcome {
                    EnterpriseResponseOutcome::Success { value, .. } => value,
                    EnterpriseResponseOutcome::Denied { denial, cache } => {
                        return Ok(EnterpriseHttpSamlRefreshAuthorizationOutcome {
                            stage: EnterpriseAuthorizationStage::IdJag,
                            outcome: EnterpriseResponseOutcome::Denied { denial, cache },
                            rotated_refresh_token: None,
                        });
                    }
                    EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                        return Ok(EnterpriseHttpSamlRefreshAuthorizationOutcome {
                            stage: EnterpriseAuthorizationStage::IdJag,
                            outcome: EnterpriseResponseOutcome::StepUpRequired {
                                requirement,
                                cache,
                            },
                            rotated_refresh_token: None,
                        });
                    }
                };
                check_stage2_authority()?;
                let (id_jag, rotated_refresh_token) = refreshed.into_parts();
                let (outcome, _) = Box::pin(self.exchange_reserved_saml_id_jag_using(
                    &admitted,
                    id_jag,
                    authorization.subject_mappings,
                    snapshot,
                    ExchangeCredentials::ProtectedFlow {
                        provider: authorization.resource_as_credentials,
                        expected_snapshot: snapshot,
                        original: &resource_as_provenance,
                        permit: &permit,
                        deadline,
                        authority: &check_stage2_authority,
                    },
                    clock.wall_now()?,
                ))
                .await?;
                check_stage2_authority()?;
                let (access, cache) = match outcome {
                    EnterpriseResponseOutcome::Success { value, cache } => (value, cache),
                    EnterpriseResponseOutcome::Denied { denial, cache } => {
                        drop(rotated_refresh_token);
                        return Ok(EnterpriseHttpSamlRefreshAuthorizationOutcome {
                            stage: EnterpriseAuthorizationStage::AccessToken,
                            outcome: EnterpriseResponseOutcome::Denied { denial, cache },
                            rotated_refresh_token: None,
                        });
                    }
                    EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                        drop(rotated_refresh_token);
                        return Ok(EnterpriseHttpSamlRefreshAuthorizationOutcome {
                            stage: EnterpriseAuthorizationStage::AccessToken,
                            outcome: EnterpriseResponseOutcome::StepUpRequired {
                                requirement,
                                cache,
                            },
                            rotated_refresh_token: None,
                        });
                    }
                };
                let value = access
                    .into_http_credential(
                        authorization.http_policy,
                        Instant::now(),
                        clock.wall_now()?,
                    )
                    .map_err(EnterpriseExchangeError::AuthorizationPolicyRejected)?;
                check_stage2_authority()?;
                Ok(EnterpriseHttpSamlRefreshAuthorizationOutcome {
                    stage: EnterpriseAuthorizationStage::AccessToken,
                    outcome: EnterpriseResponseOutcome::Success { value, cache },
                    rotated_refresh_token,
                })
            },
            revoked,
            &check_authority,
        ))
        .await
    }

    /// Redeems one locally admitted OIDC authorization code at its exact IdP
    /// endpoint without exposing the code, verifier, nonce or temporary token.
    ///
    /// The grant retains its original issuer, client registration, redirect,
    /// response policy, tenancy and nonce. Those bindings and the OIDC key
    /// issuer/generation are checked before serialization. The closed form
    /// carries only grant, code, redirect, verifier and the registered client
    /// authentication; it never carries MCP scope, resource or audience.
    ///
    /// `received_at` is the embedding's trusted wall-clock sample at call entry;
    /// monotonic elapsed time advances it through dispatch and signed-response
    /// admission. The request shares this driver's single-flight slot and is
    /// bounded by the grant expiry, caller budget and guarded fetch deadline.
    /// Every outcome consumes the code grant. There is no redirect or retry.
    ///
    /// This low-level operation does not attest browser launch or durable
    /// pending-flow custody, activate EMA, or reserve identity-assertion replay
    /// aliases. A successful identity must still pass that separate reservation
    /// before [`Self::exchange_identity_for_id_jag`] can consume it.
    pub async fn exchange_oidc_code_for_identity(
        &self,
        cx: &Cx,
        grant: OidcCodeGrant,
        idp_client_secret: &EnterpriseClientSecret,
        oidc_keys: &OidcVerificationKeys,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseIdentityAssertion>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        Box::pin(self.exchange_oidc_code_using(
            cx,
            grant,
            ExchangeCredentials::Local(idp_client_secret),
            oidc_keys,
            received_at,
        ))
        .await
    }

    /// Redeems a protected browser-flow code with its exact IdP credential.
    ///
    /// The grant must retain the verified browser-launch and callback receipts
    /// from its protected `CodeReady` record. Local codec grants are refused
    /// before credential access. The independently selected current mapping
    /// snapshot and full profile must also match before the provider store read.
    /// Acquisition and POST share one original deadline; credential rotation or
    /// revocation invalidates either pending stage. The exact `CodeReady` revision
    /// is consumed after credential acquisition and before serialization/POST.
    /// A competing or uncertain consume releases no request bytes. Qualified
    /// adapter/storage deployment and final assertion activation remain separate.
    pub async fn exchange_oidc_code_for_identity_with_provider(
        &self,
        cx: &Cx,
        grant: OidcCodeGrant,
        provider: &EnterpriseClientCredentialProvider,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        oidc_keys: &OidcVerificationKeys,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseIdentityAssertion>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        Box::pin(self.exchange_oidc_code_using(
            cx,
            grant,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            oidc_keys,
            received_at,
        ))
        .await
    }

    async fn exchange_oidc_code_using(
        &self,
        cx: &Cx,
        grant: OidcCodeGrant,
        credentials: ExchangeCredentials<'_>,
        oidc_keys: &OidcVerificationKeys,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseIdentityAssertion>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let expires_at = grant.expires_at();
        let credential_snapshot = credentials.snapshot();
        grant
            .admit_credential_snapshot(credential_snapshot)
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        grant.admit_token_request(
            &self.inner.profile,
            self.inner.response_policy,
            oidc_keys,
            clock.wall_now()?,
        )?;
        let input_deadline = clock.deadline(expires_at)?;
        let input_deadline = grant
            .custody_deadline()
            .map_or(input_deadline, |limit| limit.min(input_deadline));
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                &self.inner.profile,
                EnterpriseCredentialRole::Idp,
                deadline,
                None,
                || {
                    grant
                        .check_custody()
                        .map_err(EnterpriseExchangeError::CodeFlowRejected)
                },
            )
            .await?;
        let grant = deadline
            .run_with_credential(
                &admitted,
                async {
                    grant
                        .into_redeeming(&admitted, deadline.runtime)
                        .await
                        .map_err(map_code_custody_error)
                },
                credential.revoked(),
                || credential.check(),
            )
            .await?;
        let (request, response_admission) = grant.into_token_request(
            &self.inner.profile,
            self.inner.response_policy,
            credential.as_str()?,
            oidc_keys,
            clock.wall_now()?,
        )?;
        let response = self
            .dispatch_post(
                &admitted,
                &self.inner.idp_token_url,
                &request,
                deadline,
                &credential,
                Arc::clone(&permit),
                // Retain protected pending-flow custody through the POST.
                // Identity-assertion replay reservation belongs to the next stage.
                || {
                    response_admission
                        .check_custody()
                        .map_err(EnterpriseExchangeError::CodeFlowRejected)
                },
            )
            .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: self.inner.profile.idp_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let outcome = deadline.admit_response(&admitted, || {
            response_admission
                .admit_native_token_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    oidc_keys,
                    clock.wall_now()?,
                    credential.provenance()?,
                    response.provenance(),
                )
                .map_err(EnterpriseExchangeError::CodeFlowRejected)
        })?;
        credential.check()?;
        if let EnterpriseResponseOutcome::Success {
            value: assertion, ..
        } = &outcome
            && assertion.identity().expires_at() <= clock.wall_now()?
        {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        Ok((outcome, observation))
    }

    /// Stage 1 (RFC 8693): consumes a durably reserved OIDC identity assertion
    /// at the IdP token endpoint for an exclusively owned signed ID-JAG.
    ///
    /// `received_at` is the trusted wall-clock sample at call entry. Elapsed
    /// monotonic time advances it before response admission. The exact original
    /// profile, verification keys, tenancy and live input lifetime are checked
    /// before a confidential form is constructed or posted. No outcome releases
    /// the durable replay reservation, including a local refusal or a denial.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_identity_for_id_jag(
        &self,
        cx: &Cx,
        reserved: ReservedIdentityAssertion,
        idp_client_secret: &EnterpriseClientSecret,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_identity_using(
            cx,
            reserved,
            ExchangeCredentials::Local(idp_client_secret),
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            received_at,
        )
        .await
    }

    /// Exchanges a durably reserved identity from the protected browser/code
    /// redeemer. Its snapshot and exact original IdP credential binding,
    /// revision and generation must still match before any secret is read.
    /// Input/key/tenant admission precedes acquisition; source-store and replay
    /// guards stay live through acquisition, POST and response validation.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_identity_for_id_jag_with_provider(
        &self,
        cx: &Cx,
        reserved: ReservedIdentityAssertion,
        provider: &EnterpriseClientCredentialProvider,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_identity_using(
            cx,
            reserved,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            received_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_identity_using(
        &self,
        cx: &Cx,
        reserved: ReservedIdentityAssertion,
        credentials: ExchangeCredentials<'_>,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let (assertion, reservation) = reserved
            .into_exchange(profile)
            .map_err(map_reservation_error)?;
        reservation
            .admit_credential_snapshot(credentials.snapshot())
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        if assertion.profile != *profile
            || assertion.policy != self.inner.response_policy
            || id_jag_keys.issuer() != profile.idp_issuer()
            || id_jag_keys.generation() != profile.id_jag_key_generation()
            || !matches_tenant(
                assertion.identity.tenant().map(|tenant| tenant.as_str()),
                idp_tenant,
            )
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        let input_deadline = clock
            .input_deadline(assertion.received_at, assertion.identity.expires_at())?
            .min(reservation.identity_deadline());
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::Idp,
                deadline,
                reservation.idp_credential(),
                || reservation.check().map_err(map_reservation_error),
            )
            .await?;
        assertion
            .check_assertion_binding()
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        let scope_wire = profile.requested_scopes().as_wire_value();
        let mut fields: Vec<(&str, &str)> = vec![
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("requested_token_type", ID_JAG_TOKEN_TYPE),
            ("audience", profile.resource_as_issuer()),
            ("resource", profile.resource().as_str()),
            ("subject_token", assertion.compact_assertion.as_str()),
            ("subject_token_type", SUBJECT_TOKEN_TYPE_ID_TOKEN),
        ];
        if let Some(scope) = scope_wire.as_deref() {
            fields.push(("scope", scope));
        }
        let request = build_confidential_token_request(
            profile.idp_authentication(),
            profile.idp_client_id(),
            credential.as_str()?,
            &mut fields,
        )?;
        let response = self
            .dispatch_post(
                &admitted,
                &self.inner.idp_token_url,
                &request,
                deadline,
                &credential,
                Arc::clone(&permit),
                || reservation.check().map_err(map_reservation_error),
            )
            .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.idp_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let outcome = deadline.admit_response(&admitted, || {
            profile
                .admit_id_jag_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    id_jag_keys,
                    idp_tenant,
                    resource_tenant,
                    self.inner.response_policy,
                    clock.wall_now()?,
                )
                .map_err(EnterpriseExchangeError::ResponseRejected)
        })?;
        credential.check()?;
        reservation.check().map_err(map_reservation_error)?;
        let outcome = match outcome {
            EnterpriseResponseOutcome::Success { value, cache } => {
                let expires_at_monotonic = clock.deadline(value.effective_expires_at)?;
                if Instant::now() >= expires_at_monotonic {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                EnterpriseResponseOutcome::Success {
                    value: EnterpriseExchangedIdJag {
                        response: value,
                        identity: assertion.identity,
                        reservation,
                        expires_at_monotonic,
                    },
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((outcome, observation))
    }

    /// Stage 1 (RFC 8693, SAML 2.0 branch): consumes a one-shot replay-fenced
    /// [`super::saml::VerifiedSamlAssertionGrant`] at the IdP token endpoint
    /// over the guarded HTTPS transport and returns a branch-tagged
    /// [`super::saml::SamlExchangedIdJag`].
    ///
    /// Preserves strict OIDC/SAML branch isolation (`EnterpriseAuthBranch::Saml`)
    /// while reusing the exact same single-flight permit, caller deadline,
    /// redirect refusal, TLS peer-provenance verification, and signed ID-JAG
    /// admission boundary as OIDC exchanges.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_saml_grant_for_id_jag(
        &self,
        cx: &Cx,
        grant: super::saml::VerifiedSamlAssertionGrant,
        idp_client_secret: &EnterpriseClientSecret,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<super::saml::SamlExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_saml_grant_using(
            cx,
            grant,
            ExchangeCredentials::Local(idp_client_secret),
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            requested_scopes_override,
            received_at,
            None,
        )
        .await
    }

    /// Stage one for the durably reserved SAML branch. Every poll retains the
    /// original reservation's process/restore guard; all outcomes consume the
    /// assertion and keep its replay tombstone. This local-credential entry
    /// point does not claim native SAML browser/ACS acquisition custody.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_reserved_saml_grant_for_id_jag(
        &self,
        cx: &Cx,
        reserved: ReservedSamlAssertionGrant,
        idp_client_secret: &EnterpriseClientSecret,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<ReservedSamlExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_reserved_saml_grant_using(
            cx,
            reserved,
            ExchangeCredentials::Local(idp_client_secret),
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            requested_scopes_override,
            received_at,
        )
        .await
    }

    /// Stage one for the durably reserved SAML branch using a protected IdP
    /// [`EnterpriseClientCredentialProvider`] bound to `expected_snapshot`
    /// (`bd-043ft`).
    ///
    /// Every poll retains the original reservation's process/restore guard and
    /// live credential custody; revocation invalidates the pending exchange
    /// before response admission. Browser SSO / ACS acquisition remains a
    /// separate capability.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_reserved_saml_grant_for_id_jag_with_provider(
        &self,
        cx: &Cx,
        reserved: ReservedSamlAssertionGrant,
        provider: &EnterpriseClientCredentialProvider,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<ReservedSamlExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_reserved_saml_grant_using(
            cx,
            reserved,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            requested_scopes_override,
            received_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_reserved_saml_grant_using(
        &self,
        cx: &Cx,
        reserved: ReservedSamlAssertionGrant,
        credentials: ExchangeCredentials<'_>,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<ReservedSamlExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let (grant, reservation) = reserved
            .into_exchange(&self.inner.profile)
            .map_err(map_reservation_error)?;
        reservation
            .admit_credential_snapshot(None)
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        let (outcome, observation) = self
            .exchange_saml_grant_using(
                &admitted,
                grant,
                credentials,
                id_jag_keys,
                idp_tenant,
                resource_tenant,
                requested_scopes_override,
                received_at,
                Some(&reservation),
            )
            .await?;
        reservation.check().map_err(map_reservation_error)?;
        let outcome = match outcome {
            EnterpriseResponseOutcome::Success { value, cache } => {
                let expires_at_monotonic = clock
                    .deadline(value.id_jag().effective_expires_at())?
                    .min(reservation.identity_deadline());
                if Instant::now() >= expires_at_monotonic {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                EnterpriseResponseOutcome::Success {
                    value: ReservedSamlExchangedIdJag {
                        response: value,
                        reservation,
                        expires_at_monotonic,
                    },
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((outcome, observation))
    }

    /// Stage 1 (RFC 8693, SAML 2.0 branch) using a protected IdP credential
    /// provider bound to `expected_snapshot`.
    ///
    /// Profile, response policy, key authority, tenancy, and scope bounds are
    /// admitted before any credential read or network dispatch; credential
    /// revocation invalidates the pending stage before response admission.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_saml_grant_for_id_jag_with_provider(
        &self,
        cx: &Cx,
        grant: super::saml::VerifiedSamlAssertionGrant,
        provider: &EnterpriseClientCredentialProvider,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<super::saml::SamlExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_saml_grant_using(
            cx,
            grant,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            requested_scopes_override,
            received_at,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_saml_grant_using(
        &self,
        cx: &Cx,
        grant: super::saml::VerifiedSamlAssertionGrant,
        credentials: ExchangeCredentials<'_>,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        received_at: SystemTime,
        reservation: Option<&IdentityAssertionExchangeGuard>,
    ) -> Result<
        (
            EnterpriseResponseOutcome<super::saml::SamlExchangedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let check_reservation =
            || reservation.map_or(Ok(()), |guard| guard.check().map_err(map_reservation_error));
        check_reservation()?;
        if grant.profile() != profile
            || grant.response_policy() != self.inner.response_policy
            || id_jag_keys.issuer() != profile.idp_issuer()
            || id_jag_keys.generation() != profile.id_jag_key_generation()
            || !matches_tenant(grant.identity().tenant(), idp_tenant)
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        if let Some(override_scopes) = requested_scopes_override {
            let allowed = profile.requested_scopes().as_slice();
            if (!allowed.is_empty() && override_scopes.as_slice().is_empty())
                || !override_scopes
                    .as_slice()
                    .iter()
                    .all(|scope| allowed.contains(scope))
            {
                return Err(EnterpriseExchangeError::InvalidPolicy);
            }
        }
        let metadata_valid_until = grant.metadata_valid_until();
        let mut input_deadline = clock.deadline(grant.effective_expires_at())?;
        if let Some(md_exp) = metadata_valid_until {
            input_deadline = input_deadline.min(clock.deadline(md_exp)?);
        }
        if let Some(guard) = reservation {
            input_deadline = input_deadline.min(guard.identity_deadline());
        }
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::Idp,
                deadline,
                None,
                check_reservation,
            )
            .await?;
        let (request, pending) = super::saml::build_saml_to_id_jag_exchange_request_with_secret(
            grant,
            profile,
            credential.as_str()?,
            requested_scopes_override,
            clock.wall_now()?,
        )
        .map_err(|err| match err {
            super::saml::SamlExchangeError::AssertionExpired
            | super::saml::SamlExchangeError::Verification(
                super::saml::SamlVerificationError::Expired,
            ) => EnterpriseExchangeError::TimedOut,
            super::saml::SamlExchangeError::ScopeExpansion => {
                EnterpriseExchangeError::InvalidPolicy
            }
            super::saml::SamlExchangeError::ExchangeEncoding(enc) => enc,
            super::saml::SamlExchangeError::ResponseRejected(resp) => {
                EnterpriseExchangeError::ResponseRejected(resp)
            }
            super::saml::SamlExchangeError::ProfileMismatch
            | super::saml::SamlExchangeError::InvalidConfiguration
            | super::saml::SamlExchangeError::Verification(_)
            | super::saml::SamlExchangeError::MetadataDrift
            | super::saml::SamlExchangeError::MetadataKeyPinMismatch
            | super::saml::SamlExchangeError::ReplayDetected
            | super::saml::SamlExchangeError::ReplayCapacityExhausted
            | super::saml::SamlExchangeError::RefreshTokenRevoked
            | super::saml::SamlExchangeError::RefreshTokenRotationExhausted
            | super::saml::SamlExchangeError::RefreshTokenReuseDetected => {
                EnterpriseExchangeError::ResponseRejected(
                    EnterpriseResponseError::PolicyBindingMismatch,
                )
            }
        })?;
        let response = self
            .dispatch_post(
                &admitted,
                &self.inner.idp_token_url,
                &request,
                deadline,
                &credential,
                Arc::clone(&permit),
                check_reservation,
            )
            .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.idp_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let outcome = deadline.admit_response(&admitted, || {
            pending
                .admit_id_jag_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    id_jag_keys,
                    idp_tenant,
                    resource_tenant,
                    clock.wall_now()?,
                )
                .map_err(|err| match err {
                    super::saml::SamlExchangeError::AssertionExpired
                    | super::saml::SamlExchangeError::Verification(
                        super::saml::SamlVerificationError::Expired,
                    ) => EnterpriseExchangeError::TimedOut,
                    super::saml::SamlExchangeError::ScopeExpansion => {
                        EnterpriseExchangeError::ResponseRejected(
                            EnterpriseResponseError::ScopeRejected,
                        )
                    }
                    super::saml::SamlExchangeError::ResponseRejected(resp) => {
                        EnterpriseExchangeError::ResponseRejected(resp)
                    }
                    _ => EnterpriseExchangeError::ResponseRejected(
                        EnterpriseResponseError::PolicyBindingMismatch,
                    ),
                })
        })?;
        credential.check()?;
        check_reservation()?;
        let post_check_now = clock.wall_now()?;
        if metadata_valid_until.is_some_and(|exp| post_check_now >= exp) {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        if let EnterpriseResponseOutcome::Success { value, .. } = &outcome {
            let expires_at_monotonic = clock.deadline(value.id_jag().effective_expires_at)?;
            if Instant::now() >= expires_at_monotonic {
                return Err(EnterpriseExchangeError::TimedOut);
            }
        }
        Ok((outcome, observation))
    }

    /// Stage 1a (`COMPREHENSIVE_PLAN` §0.6): exchanges a durably reserved SAML
    /// assertion grant via RFC 8693 for a zeroizing
    /// [`ReservedSamlRefreshTokenCustody`] using a protected IdP
    /// [`EnterpriseClientCredentialProvider`] bound to `expected_snapshot`.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_reserved_saml_grant_for_refresh_token_with_provider(
        &self,
        cx: &Cx,
        reserved: ReservedSamlAssertionGrant,
        provider: &EnterpriseClientCredentialProvider,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        idp_tenant: TenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        max_refresh_lifetime: Duration,
        max_rotations: u32,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<ReservedSamlRefreshTokenCustody>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        if max_refresh_lifetime < Duration::from_secs(1)
            || max_refresh_lifetime > super::saml::MAX_SAML_REFRESH_TOKEN_LIFETIME
            || max_rotations > super::saml::MAX_SAML_REFRESH_ROTATIONS
        {
            return Err(EnterpriseExchangeError::InvalidConfiguration);
        }
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let (grant, reservation) = reserved
            .into_exchange(profile)
            .map_err(map_reservation_error)?;
        reservation
            .admit_credential_snapshot(None)
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        let check_reservation = || reservation.check().map_err(map_reservation_error);
        check_reservation()?;
        if grant.profile() != profile
            || grant.response_policy() != self.inner.response_policy
            || !matches_tenant(grant.identity().tenant(), idp_tenant)
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        if let Some(override_scopes) = requested_scopes_override {
            let allowed = profile.requested_scopes().as_slice();
            if (!allowed.is_empty() && override_scopes.as_slice().is_empty())
                || !override_scopes
                    .as_slice()
                    .iter()
                    .all(|scope| allowed.contains(scope))
            {
                return Err(EnterpriseExchangeError::InvalidPolicy);
            }
        }
        let metadata_valid_until = grant.metadata_valid_until();
        let mut input_deadline = clock
            .deadline(grant.effective_expires_at())?
            .min(reservation.identity_deadline());
        if let Some(md_exp) = metadata_valid_until {
            input_deadline = input_deadline.min(clock.deadline(md_exp)?);
        }
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let credentials = ExchangeCredentials::Protected {
            provider,
            expected_snapshot,
        };
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::Idp,
                deadline,
                None,
                check_reservation,
            )
            .await?;
        let (request, pending) =
            super::saml::build_saml_to_refresh_token_exchange_request_with_secret(
                grant,
                profile,
                credential.as_str()?,
                requested_scopes_override,
                clock.wall_now()?,
            )
            .map_err(|err| map_saml_exchange_error(err, false))?;
        let response = Box::pin(self.dispatch_post(
            &admitted,
            &self.inner.idp_token_url,
            &request,
            deadline,
            &credential,
            Arc::clone(&permit),
            check_reservation,
        ))
        .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.idp_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let outcome = deadline.admit_response(&admitted, || {
            pending
                .admit_refresh_token_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    max_refresh_lifetime,
                    max_rotations,
                    clock.wall_now()?,
                )
                .map_err(|err| map_saml_exchange_error(err, true))
        })?;
        credential.check()?;
        check_reservation()?;
        let post_check_now = clock.wall_now()?;
        if metadata_valid_until.is_some_and(|exp| post_check_now >= exp) {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        let outcome = match outcome {
            EnterpriseResponseOutcome::Success { value, cache } => {
                let mut expires_at_monotonic = clock
                    .deadline(value.expires_at())?
                    .min(reservation.identity_deadline());
                if let Some(md_exp) = metadata_valid_until {
                    expires_at_monotonic = expires_at_monotonic.min(clock.deadline(md_exp)?);
                }
                if Instant::now() >= expires_at_monotonic {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                EnterpriseResponseOutcome::Success {
                    value: ReservedSamlRefreshTokenCustody {
                        custody: value,
                        reservation,
                        expires_at_monotonic,
                    },
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((outcome, observation))
    }

    /// Stage 1b (`COMPREHENSIVE_PLAN` §0.6): consumes a one-use
    /// [`ReservedSamlRefreshTokenCustody`] via RFC 8693
    /// (`subject_token_type=urn:ietf:params:oauth:token-type:refresh_token`,
    /// `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`) using a
    /// protected IdP [`EnterpriseClientCredentialProvider`] bound to
    /// `expected_snapshot`, producing a [`ReservedSamlRefreshedIdJag`] (and any
    /// rotated refresh token bound to the same revocation handle and durable
    /// reservation).
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_saml_refresh_token_for_id_jag_with_provider(
        &self,
        cx: &Cx,
        reserved_refresh: ReservedSamlRefreshTokenCustody,
        provider: &EnterpriseClientCredentialProvider,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        max_rotated_refresh_lifetime: Duration,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<ReservedSamlRefreshedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        Box::pin(self.exchange_saml_refresh_token_using(
            cx,
            reserved_refresh,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            id_jag_keys,
            idp_tenant,
            resource_tenant,
            requested_scopes_override,
            max_rotated_refresh_lifetime,
            received_at,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_saml_refresh_token_using(
        &self,
        cx: &Cx,
        reserved_refresh: ReservedSamlRefreshTokenCustody,
        credentials: ExchangeCredentials<'_>,
        id_jag_keys: &IdJagVerificationKeys,
        idp_tenant: TenantExpectation<'_>,
        resource_tenant: ResourceTenantExpectation<'_>,
        requested_scopes_override: Option<&RequestedEnterpriseScopeSet>,
        max_rotated_refresh_lifetime: Duration,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<ReservedSamlRefreshedIdJag>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        if max_rotated_refresh_lifetime < Duration::from_secs(1)
            || max_rotated_refresh_lifetime > super::saml::MAX_SAML_REFRESH_TOKEN_LIFETIME
        {
            return Err(EnterpriseExchangeError::InvalidConfiguration);
        }
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let ReservedSamlRefreshTokenCustody {
            custody,
            reservation,
            expires_at_monotonic,
        } = reserved_refresh;
        reservation
            .admit_credential_snapshot(None)
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        let revocation_handle = custody.revocation_handle();
        let check_guards = || {
            if revocation_handle.is_revoked() {
                return Err(EnterpriseExchangeError::ReservationRejected);
            }
            reservation.check().map_err(map_reservation_error)
        };
        check_guards()?;
        if Instant::now() >= expires_at_monotonic {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        if custody.profile() != profile
            || custody.response_policy() != self.inner.response_policy
            || id_jag_keys.issuer() != profile.idp_issuer()
            || id_jag_keys.generation() != profile.id_jag_key_generation()
            || !matches_tenant(custody.saml_identity().tenant(), idp_tenant)
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        if let Some(override_scopes) = requested_scopes_override {
            let allowed = custody.granted_scopes();
            if (!allowed.is_empty() && override_scopes.as_slice().is_empty())
                || !override_scopes
                    .as_slice()
                    .iter()
                    .all(|scope| allowed.contains(scope))
            {
                return Err(EnterpriseExchangeError::InvalidPolicy);
            }
        }
        let metadata_valid_until = custody.metadata_valid_until();
        let mut input_deadline = clock
            .deadline(custody.expires_at())?
            .min(expires_at_monotonic)
            .min(reservation.identity_deadline());
        if let Some(md_exp) = metadata_valid_until {
            input_deadline = input_deadline.min(clock.deadline(md_exp)?);
        }
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::Idp,
                deadline,
                None,
                check_guards,
            )
            .await?;
        let (request, pending) =
            super::saml::build_saml_refresh_token_to_id_jag_request_with_secret(
                custody,
                profile,
                credential.as_str()?,
                requested_scopes_override,
                clock.wall_now()?,
            )
            .map_err(|err| map_saml_exchange_error(err, false))?;
        let response = {
            let mut dispatch = Box::pin(self.dispatch_post(
                &admitted,
                &self.inner.idp_token_url,
                &request,
                deadline,
                &credential,
                Arc::clone(&permit),
                check_guards,
            ));
            let mut family_revoked = std::pin::pin!(revocation_handle.externally_revoked());
            poll_fn(|task| {
                if revocation_handle.is_externally_revoked()
                    || family_revoked.as_mut().poll(task).is_ready()
                {
                    return Poll::Ready(Err(EnterpriseExchangeError::ReservationRejected));
                }
                dispatch.as_mut().poll(task)
            })
            .await?
        };
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.idp_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        check_guards()?;
        let outcome = deadline.admit_response(&admitted, || {
            pending
                .admit_id_jag_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    id_jag_keys,
                    idp_tenant,
                    resource_tenant,
                    max_rotated_refresh_lifetime,
                    clock.wall_now()?,
                )
                .map_err(|err| map_saml_exchange_error(err, true))
        })?;
        credential.check()?;
        let idp_revoked_grant = matches!(
            outcome,
            EnterpriseResponseOutcome::Denied { ref denial, .. }
                if denial.code == EnterpriseOAuthErrorCode::InvalidGrant
        );
        if idp_revoked_grant {
            reservation.check().map_err(map_reservation_error)?;
        } else {
            check_guards()?;
        }
        let post_check_now = clock.wall_now()?;
        if metadata_valid_until.is_some_and(|exp| post_check_now >= exp) {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        let outcome = match outcome {
            EnterpriseResponseOutcome::Success { value, cache } => {
                let (exchanged_id_jag, rotated_refresh) = value.into_parts();
                let mut id_jag_deadline = clock
                    .deadline(exchanged_id_jag.id_jag().effective_expires_at())?
                    .min(clock.deadline(exchanged_id_jag.saml_effective_expires_at())?)
                    .min(expires_at_monotonic)
                    .min(reservation.identity_deadline());
                if let Some(md_exp) = metadata_valid_until {
                    id_jag_deadline = id_jag_deadline.min(clock.deadline(md_exp)?);
                }
                if Instant::now() >= id_jag_deadline {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                let rotated_reserved = if let Some(rotated) = rotated_refresh {
                    let mut rotated_deadline = clock
                        .deadline(rotated.expires_at())?
                        .min(reservation.identity_deadline());
                    if let Some(md_exp) = metadata_valid_until {
                        rotated_deadline = rotated_deadline.min(clock.deadline(md_exp)?);
                    }
                    if Instant::now() >= rotated_deadline {
                        return Err(EnterpriseExchangeError::TimedOut);
                    }
                    Some(ReservedSamlRefreshTokenCustody {
                        custody: rotated,
                        reservation: reservation.share_for_rotation(),
                        expires_at_monotonic: rotated_deadline,
                    })
                } else {
                    None
                };
                EnterpriseResponseOutcome::Success {
                    value: ReservedSamlRefreshedIdJag {
                        id_jag: ReservedSamlExchangedIdJag {
                            response: exchanged_id_jag,
                            reservation,
                            expires_at_monotonic: id_jag_deadline,
                        },
                        rotated_refresh_token: rotated_reserved,
                    },
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((outcome, observation))
    }

    /// Stage 2 (RFC 7523, SAML 2.0 branch): consumes a Stage-1
    /// [`super::saml::SamlExchangedIdJag`] at the Resource AS token endpoint
    /// after verifying an explicit preexisting row in
    /// [`super::saml::SamlSubjectMappingTable`] and returns a branch-tagged
    /// [`super::saml::SamlBoundAccessToken`].
    ///
    /// Preserves strict OIDC/SAML branch isolation (`EnterpriseAuthBranch::Saml`):
    /// subject mapping resolution runs before any Resource-AS credential read or
    /// HTTP dispatch, and the returned token expiry is clamped to the earliest
    /// of the token response, reviewed mapping, ID-JAG, and IdP metadata expiry.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_saml_id_jag_for_access_token(
        &self,
        cx: &Cx,
        exchanged: super::saml::SamlExchangedIdJag,
        mappings: &super::saml::SamlSubjectMappingTable,
        expected_snapshot_digest: Sha256Digest,
        resource_as_client_secret: &EnterpriseClientSecret,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<super::saml::SamlBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_saml_id_jag_using(
            cx,
            exchanged,
            mappings,
            expected_snapshot_digest,
            ExchangeCredentials::Local(resource_as_client_secret),
            received_at,
        )
        .await
    }

    /// Stage 2 (RFC 7523, SAML 2.0 branch) using a protected Resource-AS
    /// credential provider bound to `expected_credential_snapshot`.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_saml_id_jag_for_access_token_with_provider(
        &self,
        cx: &Cx,
        exchanged: super::saml::SamlExchangedIdJag,
        mappings: &super::saml::SamlSubjectMappingTable,
        expected_snapshot_digest: Sha256Digest,
        provider: &EnterpriseClientCredentialProvider,
        expected_credential_snapshot: &EnterpriseIdentitySnapshotKey,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<super::saml::SamlBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_saml_id_jag_using(
            cx,
            exchanged,
            mappings,
            expected_snapshot_digest,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot: expected_credential_snapshot,
            },
            received_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_saml_id_jag_using(
        &self,
        cx: &Cx,
        exchanged: super::saml::SamlExchangedIdJag,
        mappings: &super::saml::SamlSubjectMappingTable,
        expected_snapshot_digest: Sha256Digest,
        credentials: ExchangeCredentials<'_>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<super::saml::SamlBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let saml_effective_expires_at = exchanged.saml_effective_expires_at();
        let (id_jag, saml_identity, saml_policy_generation, metadata_valid_until) =
            exchanged.into_driver_parts();
        if id_jag.profile != *profile || id_jag.policy != self.inner.response_policy {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        let checked_at = clock.wall_now()?;
        if checked_at >= saml_effective_expires_at
            || metadata_valid_until.is_some_and(|exp| checked_at >= exp)
        {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        let mut subject_binding = mappings
            .resolve(
                profile,
                &saml_identity,
                id_jag.assertion(),
                expected_snapshot_digest,
                checked_at,
            )
            .map_err(EnterpriseExchangeError::SubjectMappingRejected)?;
        subject_binding.clamp_expiry(id_jag.effective_expires_at);
        subject_binding.clamp_expiry(saml_effective_expires_at);
        if let Some(md_exp) = metadata_valid_until {
            subject_binding.clamp_expiry(md_exp);
        }
        let mut input_deadline = clock
            .input_deadline(id_jag.received_at, id_jag.effective_expires_at)?
            .min(mappings.review_deadline())
            .min(clock.deadline(subject_binding.expires_at())?);
        if let Some(md_exp) = metadata_valid_until {
            input_deadline = input_deadline.min(clock.deadline(md_exp)?);
        }
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                deadline,
                None,
                || subject_binding.check(clock.wall_now()?),
            )
            .await?;
        let mut fields: Vec<(&str, &str)> = vec![
            ("grant_type", JWT_BEARER_GRANT),
            ("assertion", id_jag.compact_assertion.as_str()),
        ];
        let request = build_confidential_token_request(
            profile.resource_as_authentication(),
            profile.resource_as_client_id(),
            credential.as_str()?,
            &mut fields,
        )?;
        let response = self
            .dispatch_post(
                &admitted,
                &self.inner.resource_as_token_url,
                &request,
                deadline,
                &credential,
                Arc::clone(&permit),
                || subject_binding.check(clock.wall_now()?),
            )
            .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.resource_as_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let response_time = clock.wall_now()?;
        let outcome = deadline.admit_response(&admitted, || {
            id_jag
                .admit_access_token_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    response_time,
                )
                .map_err(EnterpriseExchangeError::ResponseRejected)
        })?;
        credential.check()?;
        let post_check_now = clock.wall_now()?;
        subject_binding.check(post_check_now)?;
        if metadata_valid_until.is_some_and(|exp| post_check_now >= exp) {
            return Err(EnterpriseExchangeError::TimedOut);
        }
        let mapped = match outcome {
            EnterpriseResponseOutcome::Success { mut value, cache } => {
                value.expires_at = value.expires_at.min(subject_binding.expires_at());
                if value.expires_at <= post_check_now {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                let expires_at_monotonic = clock.deadline(value.expires_at)?.min(input_deadline);
                if Instant::now() >= expires_at_monotonic {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                EnterpriseResponseOutcome::Success {
                    value: super::saml::SamlBoundAccessToken::new(
                        value,
                        profile.clone(),
                        saml_identity,
                        subject_binding,
                        saml_policy_generation,
                        response_time,
                        expires_at_monotonic,
                    ),
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((mapped, observation))
    }

    /// Stage 2 (RFC 7523): consumes the first-stage exchange's sealed ID-JAG
    /// owner at the Resource AS for a resource-bound final MCP access token.
    ///
    /// The closed JWT-bearer form carries only grant_type, assertion and the
    /// registered authentication representation. Its scope/resource authority
    /// remains in the signed assertion and response checks, never extra form
    /// fields. `received_at` is sampled at entry and advanced by elapsed time.
    ///
    /// The mapping must preexist in the independently selected current snapshot.
    /// It joins the original stage-one OIDC facts to this exact returned ID-JAG;
    /// equal subject text alone grants nothing and unequal pairwise subjects are
    /// supported only through the reviewed row. Lookup precedes secret access,
    /// form creation and HTTP effects. All outcomes consume the assertion owner
    /// and retain its durable replay tombstone. The resulting grant and its
    /// later credential conversions cannot outlive this reviewed binding.
    pub async fn exchange_id_jag_for_access_token(
        &self,
        cx: &Cx,
        exchanged: EnterpriseExchangedIdJag,
        mappings: &EnterpriseSubjectMappingTable,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        resource_as_client_secret: &EnterpriseClientSecret,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_id_jag_using(
            cx,
            exchanged,
            mappings,
            expected_snapshot,
            ExchangeCredentials::Local(resource_as_client_secret),
            received_at,
        )
        .await
    }

    /// Redeems the exact exchanged assertion using a protected Resource-AS
    /// credential. The original protected browser/code snapshot must match the
    /// independently current subject mapping and provider. Missing or changed
    /// origin is refused before any provider read; both source-store and replay
    /// guards remain attached through the resulting HTTP credential.
    pub async fn exchange_id_jag_for_access_token_with_provider(
        &self,
        cx: &Cx,
        exchanged: EnterpriseExchangedIdJag,
        mappings: &EnterpriseSubjectMappingTable,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        provider: &EnterpriseClientCredentialProvider,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_id_jag_using(
            cx,
            exchanged,
            mappings,
            expected_snapshot,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            received_at,
        )
        .await
    }

    async fn exchange_id_jag_using(
        &self,
        cx: &Cx,
        exchanged: EnterpriseExchangedIdJag,
        mappings: &EnterpriseSubjectMappingTable,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        credentials: ExchangeCredentials<'_>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let EnterpriseExchangedIdJag {
            response: id_jag,
            identity,
            reservation,
            expires_at_monotonic,
        } = exchanged;
        reservation.check().map_err(map_reservation_error)?;
        reservation
            .admit_credential_snapshot(credentials.snapshot())
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        if let Some(origin) = reservation.authorization_code_evidence() {
            origin
                .admit_snapshot(expected_snapshot)
                .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        }
        if id_jag.profile != *profile || id_jag.policy != self.inner.response_policy {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        let input_deadline = clock
            .input_deadline(id_jag.received_at, id_jag.effective_expires_at)?
            .min(expires_at_monotonic)
            .min(reservation.identity_deadline())
            .min(mappings.review_deadline());
        let checked_at = clock.wall_now()?;
        let subject_binding = {
            let resolved = mappings
                .resolve(
                    profile,
                    &identity,
                    id_jag.assertion(),
                    expected_snapshot,
                    checked_at,
                )
                .map_err(EnterpriseExchangeError::SubjectMappingRejected)?;
            EnterpriseSubjectBinding {
                local_subject: resolved.local_subject().clone(),
                snapshot: resolved.snapshot().clone(),
                oidc_digest: resolved.oidc_digest(),
                id_jag_digest: resolved.id_jag_digest(),
                binding_digest: resolved.binding_digest(),
                checked_at: clock.wall,
                expires_at: resolved.expires_at().min(id_jag.effective_expires_at),
            }
        };
        let input_deadline = input_deadline.min(clock.deadline(subject_binding.expires_at)?);
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                deadline,
                None,
                || {
                    reservation.check().map_err(map_reservation_error)?;
                    subject_binding.check(clock.wall_now()?)
                },
            )
            .await?;
        let mut fields: Vec<(&str, &str)> = vec![
            ("grant_type", JWT_BEARER_GRANT),
            ("assertion", id_jag.compact_assertion.as_str()),
        ];
        let request = build_confidential_token_request(
            profile.resource_as_authentication(),
            profile.resource_as_client_id(),
            credential.as_str()?,
            &mut fields,
        )?;
        let response = Box::pin(self.dispatch_post(
            &admitted,
            &self.inner.resource_as_token_url,
            &request,
            deadline,
            &credential,
            Arc::clone(&permit),
            || {
                reservation.check().map_err(map_reservation_error)?;
                subject_binding.check(clock.wall_now()?)
            },
        ))
        .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.resource_as_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let received_at = clock.wall_now()?;
        let outcome = deadline.admit_response(&admitted, || {
            id_jag
                .admit_access_token_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    received_at,
                )
                .map_err(EnterpriseExchangeError::ResponseRejected)
        })?;
        credential.check()?;
        reservation.check().map_err(map_reservation_error)?;
        subject_binding.check(clock.wall_now()?)?;
        let mapped = match outcome {
            EnterpriseResponseOutcome::Success { mut value, cache } => {
                value.expires_at = value.expires_at.min(subject_binding.expires_at);
                let expires_at_monotonic = clock.deadline(value.expires_at)?.min(input_deadline);
                if Instant::now() >= expires_at_monotonic {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                EnterpriseResponseOutcome::Success {
                    value: EnterpriseBoundAccessToken {
                        response: value,
                        profile: profile.clone(),
                        subject_binding,
                        reservation,
                        received_at: clock.wall,
                        expires_at_monotonic,
                    },
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((mapped, observation))
    }

    /// Stage two for a durably reserved SAML flow. The reviewed NameID mapping
    /// and original assertion authority are checked before secret access or a
    /// Resource-AS POST. Redirects, TLS evidence, response scope, cancellation,
    /// deadlines, and durable-restore invalidation use the same guarded driver
    /// as OIDC. The closed JWT-bearer form contains no resource/scope override.
    pub async fn exchange_reserved_saml_id_jag_for_access_token(
        &self,
        cx: &Cx,
        exchanged: ReservedSamlExchangedIdJag,
        mappings: &EnterpriseSamlSubjectMappingTable,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        resource_as_client_secret: &EnterpriseClientSecret,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseSamlBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        self.exchange_reserved_saml_id_jag_using(
            cx,
            exchanged,
            mappings,
            expected_snapshot,
            ExchangeCredentials::Local(resource_as_client_secret),
            received_at,
        )
        .await
    }

    /// Stage two for a durably reserved SAML flow using a protected Resource-AS
    /// [`EnterpriseClientCredentialProvider`] bound to `expected_snapshot`
    /// (`bd-043ft`).
    ///
    /// Reviewed NameID mapping, assertion/metadata freshness, and durable
    /// reservation authority are checked before credential acquisition or
    /// network dispatch; credential revocation invalidates the pending stage
    /// before response admission.
    pub async fn exchange_reserved_saml_id_jag_for_access_token_with_provider(
        &self,
        cx: &Cx,
        exchanged: ReservedSamlExchangedIdJag,
        mappings: &EnterpriseSamlSubjectMappingTable,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        provider: &EnterpriseClientCredentialProvider,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseSamlBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        Box::pin(self.exchange_reserved_saml_id_jag_using(
            cx,
            exchanged,
            mappings,
            expected_snapshot,
            ExchangeCredentials::Protected {
                provider,
                expected_snapshot,
            },
            received_at,
        ))
        .await
    }

    async fn exchange_reserved_saml_id_jag_using(
        &self,
        cx: &Cx,
        exchanged: ReservedSamlExchangedIdJag,
        mappings: &EnterpriseSamlSubjectMappingTable,
        expected_snapshot: &EnterpriseIdentitySnapshotKey,
        credentials: ExchangeCredentials<'_>,
        received_at: SystemTime,
    ) -> Result<
        (
            EnterpriseResponseOutcome<EnterpriseSamlBoundAccessToken>,
            EnterpriseExchangeObservation,
        ),
        EnterpriseExchangeError,
    > {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let clock = ExchangeClock::new(received_at, admitted.now());
        let profile = &self.inner.profile;
        let ReservedSamlExchangedIdJag {
            response: exchanged,
            reservation,
            expires_at_monotonic,
        } = exchanged;
        reservation.check().map_err(map_reservation_error)?;
        reservation
            .admit_credential_snapshot(None)
            .map_err(EnterpriseExchangeError::CodeFlowRejected)?;
        if credentials
            .snapshot()
            .is_some_and(|cred_snapshot| cred_snapshot != expected_snapshot)
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        if exchanged.id_jag().profile != *profile
            || exchanged.id_jag().policy != self.inner.response_policy
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            ));
        }
        let mut input_deadline = clock
            .input_deadline(
                exchanged.id_jag().received_at,
                exchanged.id_jag().effective_expires_at(),
            )?
            .min(expires_at_monotonic)
            .min(reservation.identity_deadline())
            .min(mappings.review_deadline());
        if let Some(expiry) = exchanged.metadata_valid_until() {
            input_deadline = input_deadline.min(clock.deadline(expiry)?);
        }
        let subject_binding = {
            let resolved = mappings
                .resolve(profile, &exchanged, expected_snapshot, clock.wall_now()?)
                .map_err(EnterpriseExchangeError::SubjectMappingRejected)?;
            EnterpriseSamlSubjectBinding {
                identity: exchanged.saml_identity().clone(),
                name_id_format: exchanged
                    .saml_assertion()
                    .name_id_format()
                    .map(str::to_owned),
                local_subject: resolved.local_subject().clone(),
                snapshot: resolved.snapshot().clone(),
                saml_digest: resolved.saml_digest(),
                id_jag_digest: resolved.id_jag_digest(),
                binding_digest: resolved.binding_digest(),
                checked_at: clock.wall,
                expires_at: resolved.expires_at(),
            }
        };
        input_deadline = input_deadline.min(clock.deadline(subject_binding.expires_at)?);
        let deadline = ExchangeDeadline::new(
            &admitted,
            &clock,
            input_deadline,
            self.inner.fetcher.policy().deadline(),
        )?;
        let permit = credentials.acquire_permit(&self.inner.busy)?;
        let (credential, deadline) = credentials
            .acquire(
                &admitted,
                profile,
                EnterpriseCredentialRole::ResourceAuthorizationServer,
                deadline,
                None,
                || {
                    reservation.check().map_err(map_reservation_error)?;
                    subject_binding.check(clock.wall_now()?)
                },
            )
            .await?;
        let (id_jag, _) = exchanged.into_parts();
        let mut fields = vec![
            ("grant_type", JWT_BEARER_GRANT),
            ("assertion", id_jag.compact_assertion.as_str()),
        ];
        let request = build_confidential_token_request(
            profile.resource_as_authentication(),
            profile.resource_as_client_id(),
            credential.as_str()?,
            &mut fields,
        )?;
        let response = Box::pin(self.dispatch_post(
            &admitted,
            &self.inner.resource_as_token_url,
            &request,
            deadline,
            &credential,
            Arc::clone(&permit),
            || {
                reservation.check().map_err(map_reservation_error)?;
                subject_binding.check(clock.wall_now()?)
            },
        ))
        .await?;
        let observation = EnterpriseExchangeObservation {
            endpoint: profile.resource_as_token_endpoint().to_owned(),
            provenance: response.provenance().clone(),
        };
        let received_at = clock.wall_now()?;
        let outcome = deadline.admit_response(&admitted, || {
            id_jag
                .admit_access_token_response(
                    EnterpriseTokenResponse {
                        status: response.status(),
                        headers: response.headers(),
                        body: response.body(),
                    },
                    received_at,
                )
                .map_err(EnterpriseExchangeError::ResponseRejected)
        })?;
        credential.check()?;
        reservation.check().map_err(map_reservation_error)?;
        let post_check_now = clock.wall_now()?;
        subject_binding.check(post_check_now)?;
        let outcome = match outcome {
            EnterpriseResponseOutcome::Success { mut value, cache } => {
                value.expires_at = value.expires_at.min(subject_binding.expires_at);
                if value.expires_at <= post_check_now {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                let expires_at_monotonic = clock.deadline(value.expires_at)?.min(input_deadline);
                if Instant::now() >= expires_at_monotonic {
                    return Err(EnterpriseExchangeError::TimedOut);
                }
                EnterpriseResponseOutcome::Success {
                    value: EnterpriseSamlBoundAccessToken {
                        response: value,
                        profile: profile.clone(),
                        subject_binding,
                        reservation,
                        received_at: clock.wall,
                        expires_at_monotonic,
                    },
                    cache,
                }
            }
            EnterpriseResponseOutcome::Denied { denial, cache } => {
                EnterpriseResponseOutcome::Denied { denial, cache }
            }
            EnterpriseResponseOutcome::StepUpRequired { requirement, cache } => {
                EnterpriseResponseOutcome::StepUpRequired { requirement, cache }
            }
        };
        Ok((outcome, observation))
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_post(
        &self,
        cx: &Cx,
        url: &GuardedHttpsUrl,
        request: &GuardedHttpRequest,
        deadline: ExchangeDeadline,
        credential: &ExchangeCredential<'_>,
        permit: Arc<ExchangePermit>,
        check_reservation: impl Fn() -> Result<(), EnterpriseExchangeError>,
    ) -> Result<GuardedHttpConfidentialResponse, EnterpriseExchangeError> {
        let admitted = crate::http_auth::caller::with_caller(cx, admit_exchange_caller)?;
        let response = deadline
            .run_with_credential(
                &admitted,
                async {
                    self.send_post(&admitted, url, request, permit.clone())
                        .await
                },
                credential.revoked(),
                || {
                    check_reservation()?;
                    credential.check()
                },
            )
            .await?;

        if response.redirect().is_some() {
            return Err(EnterpriseExchangeError::RedirectRefused);
        }
        if response.body().len() > self.inner.fetcher.policy().response_body_bytes()
            || response.body().len() > MAX_ENTERPRISE_EXCHANGE_RESPONSE_BYTES
        {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::InvalidResponse,
            ));
        }
        verify_exchange_provenance(response.provenance(), url, &self.inner.fetcher)?;
        Ok(response)
    }

    async fn send_post(
        &self,
        cx: &Cx,
        url: &GuardedHttpsUrl,
        request: &GuardedHttpRequest,
        lifetime: Arc<dyn Send + Sync>,
    ) -> Result<GuardedHttpConfidentialResponse, EnterpriseExchangeError> {
        #[cfg(test)]
        if let Some(poster) = &self.inner.test_post {
            return poster
                .post(cx, url, request, lifetime)
                .await
                .map(GuardedHttpConfidentialResponse::from_response)
                .map_err(map_exchange_fetch_error);
        }
        Box::pin(
            self.inner
                .fetcher
                .post_confidential_with_lifetime(cx, url, request, lifetime),
        )
        .await
        .map_err(map_exchange_fetch_error)
    }
}

type ExchangeAuthority<'a> = &'a (dyn Fn() -> Result<(), EnterpriseExchangeError> + Sync);

/// Raw local primitives and protected custody have distinct public entry
/// points. The selected source is closed before any asynchronous work, so a
/// provider refusal can never fall back to a caller-supplied secret.
enum ExchangeCredentials<'a> {
    Local(&'a EnterpriseClientSecret),
    Protected {
        provider: &'a EnterpriseClientCredentialProvider,
        expected_snapshot: &'a EnterpriseIdentitySnapshotKey,
    },
    ProtectedFlow {
        provider: &'a EnterpriseClientCredentialProvider,
        expected_snapshot: &'a EnterpriseIdentitySnapshotKey,
        original: &'a EnterpriseCredentialProvenance,
        permit: &'a Arc<ExchangePermit>,
        deadline: ExchangeDeadline,
        authority: ExchangeAuthority<'a>,
    },
}

impl<'a> ExchangeCredentials<'a> {
    fn snapshot(&self) -> Option<&EnterpriseIdentitySnapshotKey> {
        match self {
            Self::Local(_) => None,
            Self::Protected {
                expected_snapshot, ..
            }
            | Self::ProtectedFlow {
                expected_snapshot, ..
            } => Some(*expected_snapshot),
        }
    }

    fn acquire_permit(
        &self,
        busy: &Arc<AtomicBool>,
    ) -> Result<Arc<ExchangePermit>, EnterpriseExchangeError> {
        if let Self::ProtectedFlow {
            permit, authority, ..
        } = self
        {
            authority()?;
            if !Arc::ptr_eq(&permit.0, busy) {
                return Err(EnterpriseExchangeError::InvalidConfiguration);
            }
            return Ok(Arc::clone(permit));
        }
        ExchangePermit::acquire(Arc::clone(busy)).map(Arc::new)
    }

    async fn acquire(
        self,
        admitted: &Cx,
        profile: &EnterpriseProfile,
        role: EnterpriseCredentialRole,
        mut deadline: ExchangeDeadline,
        original_credential: Option<&EnterpriseCredentialProvenance>,
        check_input: impl Fn() -> Result<(), EnterpriseExchangeError>,
    ) -> Result<(ExchangeCredential<'a>, ExchangeDeadline), EnterpriseExchangeError> {
        let (authority, frozen) = if let Self::ProtectedFlow {
            deadline: original_deadline,
            authority,
            original,
            ..
        } = &self
        {
            deadline.monotonic = deadline.monotonic.min(original_deadline.monotonic);
            deadline.runtime = deadline.runtime.min(original_deadline.runtime);
            (Some(*authority), Some(*original))
        } else {
            (None, None)
        };
        if let Some(check) = authority {
            check()?;
        }
        deadline.check(admitted)?;
        check_input()?;
        match self {
            Self::Local(secret) => Ok((ExchangeCredential::Local(secret), deadline)),
            Self::Protected {
                provider,
                expected_snapshot,
            }
            | Self::ProtectedFlow {
                provider,
                expected_snapshot,
                ..
            } => {
                let selected = provider
                    .select(profile, expected_snapshot, role)
                    .map_err(EnterpriseExchangeError::CredentialRejected)?;
                if let Some(original) = original_credential {
                    original
                        .admit_selection(&selected.provenance())
                        .map_err(EnterpriseExchangeError::CredentialRejected)?;
                }
                if let Some(original) = frozen {
                    original
                        .admit_selection(&selected.provenance())
                        .map_err(EnterpriseExchangeError::CredentialRejected)?;
                }
                let deadline = deadline.cap_until(admitted, selected.valid_until())?;
                let lease = deadline
                    .run_with_credential(
                        admitted,
                        async {
                            selected
                                .read(admitted, deadline.runtime)
                                .await
                                .map_err(EnterpriseExchangeError::CredentialRejected)
                        },
                        selected.revoked(),
                        || {
                            if let Some(check) = authority {
                                check()?;
                            }
                            check_input()?;
                            selected
                                .check()
                                .map_err(EnterpriseExchangeError::CredentialRejected)
                        },
                    )
                    .await?;
                Ok((ExchangeCredential::Protected { lease, authority }, deadline))
            }
        }
    }
}

enum ExchangeCredential<'a> {
    Local(&'a EnterpriseClientSecret),
    Protected {
        lease: EnterpriseCredentialLease,
        authority: Option<ExchangeAuthority<'a>>,
    },
}

impl ExchangeCredential<'_> {
    fn provenance(
        &self,
    ) -> Result<Option<EnterpriseCredentialProvenance>, EnterpriseExchangeError> {
        self.check()?;
        match self {
            Self::Local(_) => Ok(None),
            Self::Protected { lease, .. } => lease
                .provenance()
                .map(Some)
                .map_err(EnterpriseExchangeError::CredentialRejected),
        }
    }

    fn as_str(&self) -> Result<&str, EnterpriseExchangeError> {
        self.check()?;
        match self {
            Self::Local(secret) => Ok(secret.as_str()),
            Self::Protected { lease, .. } => lease
                .as_str()
                .map_err(EnterpriseExchangeError::CredentialRejected),
        }
    }

    fn check(&self) -> Result<(), EnterpriseExchangeError> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Protected { lease, authority } => {
                if let Some(check) = authority {
                    check()?;
                }
                lease
                    .check()
                    .map_err(EnterpriseExchangeError::CredentialRejected)
            }
        }
    }

    async fn revoked(&self) {
        match self {
            Self::Local(_) => std::future::pending().await,
            Self::Protected { lease, .. } => lease.revoked().await,
        }
    }
}

/// One trusted wall sample advances with monotonic elapsed time. Caller time
/// selects admission; it cannot freeze a signed lifetime across slow I/O or
/// restart the final bearer lifetime when the credential is later installed.
struct ExchangeClock {
    wall: SystemTime,
    monotonic: Instant,
    runtime: Time,
}

impl ExchangeClock {
    fn new(wall: SystemTime, runtime: Time) -> Self {
        Self {
            wall,
            monotonic: Instant::now(),
            runtime,
        }
    }

    fn wall_now(&self) -> Result<SystemTime, EnterpriseExchangeError> {
        self.wall.checked_add(self.monotonic.elapsed()).ok_or(
            EnterpriseExchangeError::ResponseRejected(EnterpriseResponseError::InvalidLifetime),
        )
    }

    fn deadline(&self, expires_at: SystemTime) -> Result<Instant, EnterpriseExchangeError> {
        let remaining = expires_at.duration_since(self.wall).map_err(|_| {
            EnterpriseExchangeError::ResponseRejected(EnterpriseResponseError::InvalidLifetime)
        })?;
        self.monotonic
            .checked_add(remaining)
            .ok_or(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::InvalidLifetime,
            ))
    }

    fn input_deadline(
        &self,
        admitted_at: SystemTime,
        expires_at: SystemTime,
    ) -> Result<Instant, EnterpriseExchangeError> {
        if self.wall < admitted_at || self.wall >= expires_at {
            return Err(EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::InvalidLifetime,
            ));
        }
        self.deadline(expires_at)
    }
}

/// One absolute bound covers preparation, transport, and response verification.
/// Neither receiving the HTTP response nor entering synchronous signature work
/// restarts the caller's runtime clock or the monotonic policy deadline.
#[derive(Clone, Copy)]
struct ExchangeDeadline {
    monotonic: Instant,
    runtime: Time,
}

impl ExchangeDeadline {
    fn new(
        admitted: &Cx,
        clock: &ExchangeClock,
        input_deadline: Instant,
        timeout: Duration,
    ) -> Result<Self, EnterpriseExchangeError> {
        let remaining = input_deadline
            .checked_duration_since(clock.monotonic)
            .filter(|remaining| !remaining.is_zero())
            .ok_or(EnterpriseExchangeError::TimedOut)?;
        let timeout = timeout.min(remaining);
        let nanos = u64::try_from(timeout.as_nanos())
            .map_err(|_| EnterpriseExchangeError::InvalidPolicy)?;
        let runtime = clock.runtime.saturating_add_nanos(nanos);
        let deadline = Self {
            monotonic: clock
                .monotonic
                .checked_add(timeout)
                .ok_or(EnterpriseExchangeError::InvalidPolicy)?,
            runtime: admitted
                .budget()
                .deadline
                .map_or(runtime, |limit| limit.min(runtime)),
        };
        deadline.check(admitted)?;
        Ok(deadline)
    }

    fn check(self, admitted: &Cx) -> Result<(), EnterpriseExchangeError> {
        crate::http_auth::caller::with_caller(admitted, || {
            let current = admit_exchange_caller()?;
            let held = admitted.capabilities();
            let active = current.capabilities();
            if (held.entropy && !active.entropy) || (held.remote && !active.remote) {
                return Err(EnterpriseExchangeError::RuntimeUnavailable);
            }
            if current.now() >= self.runtime || Instant::now() >= self.monotonic {
                return Err(EnterpriseExchangeError::TimedOut);
            }
            Ok(())
        })
    }

    fn cap_until(
        self,
        admitted: &Cx,
        valid_until: Instant,
    ) -> Result<Self, EnterpriseExchangeError> {
        let remaining = valid_until
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(EnterpriseExchangeError::CredentialRejected(
                EnterpriseCredentialError::Expired,
            ))?;
        let nanos = u64::try_from(remaining.as_nanos()).unwrap_or(u64::MAX);
        let capped = Self {
            monotonic: self.monotonic.min(valid_until),
            runtime: self.runtime.min(admitted.now().saturating_add_nanos(nanos)),
        };
        capped.check(admitted)?;
        Ok(capped)
    }

    /// One caller-owned polling boundary covers protected acquisition and the
    /// native POST. Rotation has its own wakeup; neither it nor cancellation
    /// waits for the underlying provider or socket to become ready.
    async fn run_with_credential<T>(
        self,
        admitted: &Cx,
        operation: impl Future<Output = Result<T, EnterpriseExchangeError>>,
        revoked: impl Future<Output = ()>,
        check_authority: impl Fn() -> Result<(), EnterpriseExchangeError>,
    ) -> Result<T, EnterpriseExchangeError> {
        CallerContextFuture::new(admitted, async {
            let mut timer = std::pin::pin!(Sleep::new(self.runtime));
            let (_sender, mut receiver) = oneshot::channel::<()>();
            let mut cancelled = std::pin::pin!(receiver.recv(admitted));
            let mut revoked = std::pin::pin!(revoked);
            let mut operation = std::pin::pin!(operation);
            poll_fn(|task| {
                check_authority()?;
                self.check(admitted)?;
                if cancelled.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Err(EnterpriseExchangeError::Cancelled));
                }
                if revoked.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Err(EnterpriseExchangeError::CredentialRejected(
                        EnterpriseCredentialError::Revoked,
                    )));
                }
                if timer.as_mut().poll(task).is_ready() {
                    self.check(admitted)?;
                    return Poll::Ready(Err(EnterpriseExchangeError::TimedOut));
                }
                let result = operation.as_mut().poll(task);
                check_authority()?;
                self.check(admitted)?;
                result
            })
            .await
        })
        .await
    }

    /// A validated token is still private until the caller and original
    /// deadline are re-admitted. Cancellation or expiry during synchronous
    /// decoding drops the protected outcome instead of releasing authority.
    fn admit_response<T>(
        self,
        admitted: &Cx,
        decode: impl FnOnce() -> Result<T, EnterpriseExchangeError>,
    ) -> Result<T, EnterpriseExchangeError> {
        self.check(admitted)?;
        let outcome = decode()?;
        self.check(admitted)?;
        Ok(outcome)
    }
}

fn matches_tenant(tenant: Option<&str>, expected: TenantExpectation<'_>) -> bool {
    match expected {
        TenantExpectation::SingleTenant => tenant.is_none(),
        TenantExpectation::Exact(expected) => tenant == Some(expected),
    }
}

impl fmt::Debug for EnterpriseExchangeDriver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnterpriseExchangeDriver")
            .finish_non_exhaustive()
    }
}

struct ExchangePermit(Arc<AtomicBool>);

impl ExchangePermit {
    fn acquire(busy: Arc<AtomicBool>) -> Result<Self, EnterpriseExchangeError> {
        busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EnterpriseExchangeError::ExchangeInProgress)?;
        Ok(Self(busy))
    }
}

impl Drop for ExchangePermit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn admit_exchange_caller() -> Result<Cx, EnterpriseExchangeError> {
    let current = Cx::current().ok_or(EnterpriseExchangeError::RuntimeUnavailable)?;
    if current.checkpoint().is_err() {
        return Err(EnterpriseExchangeError::Cancelled);
    }
    let caps = current.capabilities();
    if !caps.io || !caps.time || !caps.spawn || current.timer_driver().is_none() {
        return Err(EnterpriseExchangeError::RuntimeUnavailable);
    }
    if current
        .budget()
        .deadline
        .is_some_and(|limit| current.now() >= limit)
    {
        return Err(EnterpriseExchangeError::TimedOut);
    }
    Ok(current)
}

fn map_exchange_fetch_error(error: GuardedHttpFetchError) -> EnterpriseExchangeError {
    match error {
        GuardedHttpFetchError::Cancelled => EnterpriseExchangeError::Cancelled,
        GuardedHttpFetchError::DeadlineExceeded => EnterpriseExchangeError::TimedOut,
        _ => EnterpriseExchangeError::TransportFailed,
    }
}

fn map_reservation_error(error: IdentityAssertionReplayError) -> EnterpriseExchangeError {
    match error {
        IdentityAssertionReplayError::InvalidAssertion => {
            EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            )
        }
        _ => EnterpriseExchangeError::ReservationRejected,
    }
}

fn map_saml_exchange_error(
    error: super::saml::SamlExchangeError,
    from_response: bool,
) -> EnterpriseExchangeError {
    match error {
        super::saml::SamlExchangeError::InvalidConfiguration => {
            EnterpriseExchangeError::InvalidConfiguration
        }
        super::saml::SamlExchangeError::AssertionExpired
        | super::saml::SamlExchangeError::Verification(
            super::saml::SamlVerificationError::Expired,
        ) => EnterpriseExchangeError::TimedOut,
        super::saml::SamlExchangeError::ScopeExpansion => {
            if from_response {
                EnterpriseExchangeError::ResponseRejected(EnterpriseResponseError::ScopeRejected)
            } else {
                EnterpriseExchangeError::InvalidPolicy
            }
        }
        super::saml::SamlExchangeError::ExchangeEncoding(enc) => enc,
        super::saml::SamlExchangeError::ResponseRejected(resp) => {
            EnterpriseExchangeError::ResponseRejected(resp)
        }
        super::saml::SamlExchangeError::RefreshTokenRevoked => {
            EnterpriseExchangeError::ReservationRejected
        }
        super::saml::SamlExchangeError::ProfileMismatch
        | super::saml::SamlExchangeError::Verification(_)
        | super::saml::SamlExchangeError::MetadataDrift
        | super::saml::SamlExchangeError::MetadataKeyPinMismatch
        | super::saml::SamlExchangeError::ReplayDetected
        | super::saml::SamlExchangeError::ReplayCapacityExhausted
        | super::saml::SamlExchangeError::RefreshTokenRotationExhausted
        | super::saml::SamlExchangeError::RefreshTokenReuseDetected => {
            EnterpriseExchangeError::ResponseRejected(
                EnterpriseResponseError::PolicyBindingMismatch,
            )
        }
    }
}

fn map_code_custody_error(
    error: super::oidc::persistence::OidcPendingFlowError,
) -> EnterpriseExchangeError {
    use super::oidc::persistence::OidcPendingFlowError;
    match error {
        OidcPendingFlowError::Cancelled => EnterpriseExchangeError::Cancelled,
        OidcPendingFlowError::TimedOut | OidcPendingFlowError::Expired => {
            EnterpriseExchangeError::TimedOut
        }
        OidcPendingFlowError::CodeFlow(error) => EnterpriseExchangeError::CodeFlowRejected(error),
        _ => EnterpriseExchangeError::CodeFlowRejected(
            OidcCodeFlowError::PersistentCustodyUnavailable,
        ),
    }
}

fn verify_exchange_provenance(
    peer: &GuardedHttpPeerProvenance,
    url: &GuardedHttpsUrl,
    fetcher: &GuardedHttpFetcher,
) -> Result<(), EnterpriseExchangeError> {
    if peer.host != url.host()
        || peer.selected_address.port() != url.port()
        || peer.root_policy_revision != fetcher.root_identity()
        || peer.alpn.as_deref().is_some_and(|alpn| alpn != b"http/1.1")
        || peer.tls_protocol.as_deref().is_some_and(|protocol| {
            protocol.is_empty()
                || protocol.len() > 64
                || !protocol.is_ascii()
                || protocol.chars().any(char::is_control)
        })
    {
        return Err(EnterpriseExchangeError::EvidenceMismatch);
    }
    Ok(())
}

fn encode_form_component(value: &str) -> SecretString {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    // Pre-size for worst-case percent-encoding so secret bytes never leave
    // unzeroized copies in an abandoned heap buffer after a reallocation.
    let mut encoded = String::with_capacity(value.len().saturating_mul(3));
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            b' ' => encoded.push('+'),
            _ => {
                encoded.push('%');
                encoded.push(char::from(HEX[usize::from(byte >> 4)]));
                encoded.push(char::from(HEX[usize::from(byte & 15)]));
            }
        }
    }
    SecretString::from_string(encoded)
}

pub(super) fn build_confidential_token_request<'a>(
    auth: EnterpriseClientAuthentication,
    client_id: &'a str,
    client_secret: &'a str,
    fields: &mut Vec<(&str, &'a str)>,
) -> Result<GuardedHttpRequest, EnterpriseExchangeError> {
    build_confidential_token_request_with_limit(
        auth,
        client_id,
        client_secret,
        fields,
        MAX_ENTERPRISE_EXCHANGE_FORM_BYTES,
    )
}

pub(super) fn build_confidential_token_request_with_limit<'a>(
    auth: EnterpriseClientAuthentication,
    client_id: &'a str,
    client_secret: &'a str,
    fields: &mut Vec<(&str, &'a str)>,
    max_form_bytes: usize,
) -> Result<GuardedHttpRequest, EnterpriseExchangeError> {
    let basic_header = match auth {
        EnterpriseClientAuthentication::ClientSecretBasic => {
            let encoded_id = encode_form_component(client_id);
            let encoded_secret = encode_form_component(client_secret);
            let header = H1Request::post("/")
                .basic_auth(encoded_id.as_str(), Some(encoded_secret.as_str()))
                .build()
                .headers
                .into_iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .map(|(_, value)| value)
                .ok_or(EnterpriseExchangeError::EncodingFailed)?;
            Some(SecretString::from_string(header))
        }
        EnterpriseClientAuthentication::ClientSecretPost => {
            fields.push(("client_id", client_id));
            fields.push(("client_secret", client_secret));
            None
        }
    };

    let mut encoded_fields = Vec::with_capacity(fields.len());
    let mut total_len = 0usize;
    for (index, (name, value)) in fields.iter().enumerate() {
        let encoded_name = encode_form_component(name);
        let encoded_value = encode_form_component(value);
        let sep = usize::from(index != 0);
        total_len = total_len
            .saturating_add(sep)
            .saturating_add(encoded_name.as_str().len())
            .saturating_add(1)
            .saturating_add(encoded_value.as_str().len());
        if total_len > max_form_bytes {
            return Err(EnterpriseExchangeError::EncodingFailed);
        }
        encoded_fields.push((encoded_name, encoded_value));
    }
    // Exact capacity prevents reallocating secret-bearing form bytes.
    let mut body_text = String::with_capacity(total_len);
    for (index, (encoded_name, encoded_value)) in encoded_fields.iter().enumerate() {
        if index != 0 {
            body_text.push('&');
        }
        body_text.push_str(encoded_name.as_str());
        body_text.push('=');
        body_text.push_str(encoded_value.as_str());
    }
    let body_secret = SecretString::from_string(body_text);
    let mut request = GuardedHttpRequest::new(
        "application/x-www-form-urlencoded",
        body_secret.as_str().as_bytes().to_vec(),
    )
    .map_err(|_| EnterpriseExchangeError::EncodingFailed)?;
    if let Some(header) = basic_header {
        request = request
            .with_authorization(header.as_str())
            .map_err(|_| EnterpriseExchangeError::EncodingFailed)?;
    }
    Ok(request)
}
