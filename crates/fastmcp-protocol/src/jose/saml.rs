//! Bounded, zero-XXE SAML 2.0 assertion & metadata verification (`AUTHX-04`).
//!
//! This module provides local cryptographic verification for signed SAML 2.0
//! assertions (`<saml:Assertion>` or a `<samlp:Response>` carrying exactly one
//! directly signed `<saml:Assertion>`) and `<md:EntityDescriptor>` IdP metadata
//! documents, using exclusively `ring` (`RSA_PKCS1_2048_8192_SHA256`) and
//! `fastmcp_core::crypto::sha256_bounded`.
//!
//! Security boundaries enforced locally:
//! - Distinct trusted key import (`SamlVerificationKeys`), never convertible
//!   from `OidcVerificationKeys` or `IdJagVerificationKeys`.
//! - Bounded strict XML parser with zero external entities: refuses `<!DOCTYPE`,
//!   `<!ENTITY`, comments (`<!--`), `<![CDATA[`, non-XML processing
//!   instructions, custom entity references, duplicate attributes, and duplicate
//!   `ID`/`Id`/`id`/`xml:id` attributes anywhere in the document.
//! - Anti-XSW envelope rules: admits only a single `<saml:Assertion>` root or a
//!   `<samlp:Response>` with exactly one direct `<saml:Assertion>` child, one
//!   enveloped `<ds:Signature>` directly referencing `#<Assertion/@ID>`, and
//!   zero `<ds:Object>` or nested/sibling `<saml:Assertion>` elements.
//! - Real W3C Exclusive XML Canonicalization (`xml-exc-c14n#`), constant-time
//!   SHA-256 digest verification, and RSA-SHA256 signature verification.
//! - Strict RFC 3339 UTC timestamp validation against `JwtTimePolicy`.
//!
//! No-claim boundary: local signature and schema verification does not prove
//! browser/ACS delivery, replay protection, IdP metadata authenticity outside
//! operator-pinned digests, or RFC 8693 exchange authorization. Those duties
//! stay with the owning enterprise client layer (`http_auth::enterprise::saml`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use fastmcp_core::{CanonicalHttpUrl, Sha256Digest, crypto::sha256_bounded};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};

use super::enterprise::{
    JwtTimePolicy, MAX_ENTERPRISE_IDENTIFIER_BYTES, MAX_ENTERPRISE_TENANT_BYTES, TenantExpectation,
};
use super::{
    ADMITTED_RSA_MODULUS_BYTE_LENGTHS, ADMITTED_RSA_PUBLIC_EXPONENT, AdmittedRsaJwks,
    MAX_JWKS_BYTES, MAX_JWKS_KEYS, MAX_JWS_SIGNATURE_BYTES, MAX_KID_BYTES,
};

/// SAML 2.0 Assertion XML namespace.
pub const NS_SAML2_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// SAML 2.0 Protocol XML namespace.
pub const NS_SAML2_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 Metadata XML namespace.
pub const NS_SAML2_METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// XML Digital Signature Core namespace.
pub const NS_XMLDSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
/// W3C Exclusive XML Canonicalization 1.0 algorithm URI & namespace.
pub const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// XML-DSig Enveloped Signature transform URI.
pub const ALG_ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// XML-DSig RSA-SHA256 signature algorithm URI (the sole admitted signing algorithm).
pub const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
/// XML-Enc SHA-256 digest algorithm URI (the sole admitted digest algorithm).
pub const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// SAML 2.0 Bearer subject confirmation method URI.
pub const SAML2_CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// SAML 2.0 protocol success status code URI.
pub const SAML2_STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";

/// Maximum admitted SAML XML document bytes (64 KiB).
pub const MAX_SAML_ASSERTION_BYTES: usize = 64 * 1024;
/// Maximum admitted SAML IdP metadata document bytes (64 KiB).
pub const MAX_SAML_METADATA_BYTES: usize = 64 * 1024;
/// Maximum parsed XML elements in one SAML document.
pub const MAX_XML_ELEMENTS: usize = 512;
/// Maximum XML element nesting depth.
pub const MAX_XML_DEPTH: usize = 32;
/// Maximum attributes on any single XML element.
pub const MAX_XML_ATTRIBUTES: usize = 32;
/// Maximum UTF-8 bytes in a SAML NameID subject.
pub const MAX_SAML_SUBJECT_BYTES: usize = 255;
/// Maximum UTF-8 bytes in a SAML Assertion `@ID`.
pub const MAX_SAML_ASSERTION_ID_BYTES: usize = 256;
/// Maximum UTF-8 bytes in a decoded X.509 certificate embedded in XML-DSig/metadata.
pub const MAX_SAML_CERT_DER_BYTES: usize = 16 * 1024;

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";
const MAX_UNIX_SECONDS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const MAX_XML_TEXT_BYTES: usize = 32 * 1024;
const MAX_C14N_OUTPUT_BYTES: usize = MAX_SAML_ASSERTION_BYTES * 2;
const DEFAULT_TENANT_ATTRIBUTE_NAME: &str = "tenant";

/// Fixed, redacted verification diagnostics. Never carries raw XML, assertions,
/// subjects, keys, issuers, or peer text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SamlVerificationError {
    /// Operator configuration or expectation is invalid.
    InvalidConfiguration,
    /// Trusted verification key material is invalid.
    InvalidKeys,
    /// Input document exceeded a hard resource bound.
    TooLarge,
    /// XML syntax was malformed or violated strict zero-XXE grammar.
    MalformedXml,
    /// XML contained a forbidden construct (`<!DOCTYPE`, `<!ENTITY`, comments, CDATA, PI).
    ForbiddenXmlConstruct,
    /// Multiple elements in the XML document declared the same ID value.
    DuplicateId,
    /// SAML envelope violated anti-XSW structural rules (e.g. multiple assertions, `<ds:Object>`).
    InvalidStructure,
    /// Signature or digest algorithm is not admitted (only RSA-SHA256 + SHA-256 + Exc-C14N).
    UnsupportedAlgorithm,
    /// `<ds:DigestValue>` did not match the Exc-C14N SHA-256 digest of the assertion.
    InvalidDigest,
    /// `<ds:SignatureValue>` did not verify under any trusted key in `SamlVerificationKeys`.
    InvalidSignature,
    /// Selected key identifier or pinned certificate digest did not match trusted keys.
    KeyMismatch,
    /// Issuer, Audience, Recipient, Destination, InResponseTo, or tenant did not match.
    BindingMismatch,
    /// SAML claims or metadata fields were missing or malformed.
    InvalidClaims,
    /// Timestamp syntax, ordering, or maximum lifetime was invalid.
    InvalidTime,
    /// Assertion or confirmation window has expired.
    Expired,
    /// Assertion is not yet valid (`NotBefore` or `IssueInstant` in the future beyond skew).
    NotYetValid,
    /// Authentication instant exceeded `max_authentication_age`.
    AuthenticationTooOld,
}

impl fmt::Display for SamlVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "invalid SAML verification configuration",
            Self::InvalidKeys => "invalid SAML verification keys",
            Self::TooLarge => "SAML XML document exceeds its resource bound",
            Self::MalformedXml => "malformed SAML XML document",
            Self::ForbiddenXmlConstruct => {
                "SAML XML contains a forbidden construct (DOCTYPE, ENTITY, comment, CDATA, or PI)"
            }
            Self::DuplicateId => "SAML XML contains duplicate element ID attributes",
            Self::InvalidStructure => "SAML XML violates single-assertion anti-XSW structure",
            Self::UnsupportedAlgorithm => "SAML XML-DSig algorithm or transform is not admitted",
            Self::InvalidDigest => "SAML XML-DSig reference digest mismatch",
            Self::InvalidSignature => "SAML XML-DSig RSA-SHA256 signature verification failed",
            Self::KeyMismatch => "SAML signing key or certificate pin is not trusted",
            Self::BindingMismatch => {
                "SAML assertion does not match expected issuer/audience/recipient"
            }
            Self::InvalidClaims => "SAML assertion or metadata claims are missing or invalid",
            Self::InvalidTime => "SAML timestamp or validity window is invalid",
            Self::Expired => "SAML assertion or metadata has expired",
            Self::NotYetValid => "SAML assertion is not yet valid",
            Self::AuthenticationTooOld => "SAML authentication instant exceeds maximum allowed age",
        })
    }
}

impl std::error::Error for SamlVerificationError {}

/// An explicit RSA public key admitted for SAML 2.0 XML-DSig verification.
#[derive(Clone, Eq, PartialEq)]
pub struct SamlRsaKeySpec {
    /// Exact operator-assigned key identifier (matched if `<ds:KeyName>` is present).
    pub key_id: String,
    /// Big-endian unsigned RSA modulus bytes (256, 384, or 512 bytes; top bit must be set).
    pub modulus: Vec<u8>,
    /// Big-endian unsigned RSA public exponent bytes (must equal 65537 = `[0x01, 0x00, 0x01]`).
    pub exponent: Vec<u8>,
    /// Optional SHA-256 digest pin of the IdP's DER-encoded X.509 signing certificate.
    pub cert_sha256: Option<Sha256Digest>,
}

impl fmt::Debug for SamlRsaKeySpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlRsaKeySpec")
            .field("key_id", &self.key_id)
            .field("modulus_bytes", &self.modulus.len())
            .field("has_cert_pin", &self.cert_sha256.is_some())
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
struct SamlAdmittedKey {
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    cert_sha256: Option<Sha256Digest>,
}

/// Public keys explicitly authorized by the operator for one SAML 2.0 IdP issuer.
///
/// Deliberately distinct from `OidcVerificationKeys` and `IdJagVerificationKeys`
/// with no implicit conversion between them.
#[derive(Clone)]
pub struct SamlVerificationKeys {
    issuer: String,
    generation: u64,
    keys: BTreeMap<String, SamlAdmittedKey>,
    document_digest: Sha256Digest,
}

impl SamlVerificationKeys {
    /// Imports SAML signing verification keys from an explicit trusted RSA JWKS document.
    pub fn from_trusted_jwks(
        issuer: impl Into<String>,
        generation: u64,
        jwks: &[u8],
    ) -> Result<Self, SamlVerificationError> {
        let issuer = issuer.into();
        validate_saml_entity_id(&issuer)?;
        if generation == 0 {
            return Err(SamlVerificationError::InvalidConfiguration);
        }
        let admitted =
            AdmittedRsaJwks::from_json(jwks).map_err(|_| SamlVerificationError::InvalidKeys)?;
        let document_digest =
            sha256_bounded(jwks, MAX_JWKS_BYTES).map_err(|_| SamlVerificationError::InvalidKeys)?;
        let mut keys = BTreeMap::new();
        for (kid, jwk) in admitted.keys {
            keys.insert(
                kid,
                SamlAdmittedKey {
                    modulus: jwk.modulus,
                    exponent: jwk.exponent,
                    cert_sha256: None,
                },
            );
        }
        Ok(Self {
            issuer,
            generation,
            keys,
            document_digest,
        })
    }

    /// Imports SAML signing verification keys from explicit RSA public key components
    /// and optional X.509 certificate SHA-256 pins.
    pub fn from_rsa_components(
        issuer: impl Into<String>,
        generation: u64,
        specs: &[SamlRsaKeySpec],
    ) -> Result<Self, SamlVerificationError> {
        let issuer = issuer.into();
        validate_saml_entity_id(&issuer)?;
        if generation == 0 || specs.is_empty() || specs.len() > MAX_JWKS_KEYS {
            return Err(SamlVerificationError::InvalidKeys);
        }
        let mut keys = BTreeMap::new();
        let mut digest_input = Vec::new();
        digest_input.extend_from_slice(b"FAMCPSAMLKEYS\x00\x01");
        digest_input.extend_from_slice(&(issuer.len() as u32).to_be_bytes());
        digest_input.extend_from_slice(issuer.as_bytes());
        digest_input.extend_from_slice(&generation.to_be_bytes());
        for spec in specs {
            if spec.key_id.is_empty()
                || spec.key_id.len() > MAX_KID_BYTES
                || spec.key_id.chars().any(char::is_control)
                || spec.key_id.trim() != spec.key_id
            {
                return Err(SamlVerificationError::InvalidKeys);
            }
            if !ADMITTED_RSA_MODULUS_BYTE_LENGTHS.contains(&spec.modulus.len())
                || (spec.modulus[0] & 0x80) == 0
                || spec.exponent.as_slice() != ADMITTED_RSA_PUBLIC_EXPONENT
            {
                return Err(SamlVerificationError::InvalidKeys);
            }
            let entry = SamlAdmittedKey {
                modulus: spec.modulus.clone(),
                exponent: spec.exponent.clone(),
                cert_sha256: spec.cert_sha256,
            };
            if keys.insert(spec.key_id.clone(), entry).is_some() {
                return Err(SamlVerificationError::InvalidKeys);
            }
        }
        for (kid, key) in &keys {
            digest_input.extend_from_slice(&(kid.len() as u32).to_be_bytes());
            digest_input.extend_from_slice(kid.as_bytes());
            digest_input.extend_from_slice(&(key.modulus.len() as u32).to_be_bytes());
            digest_input.extend_from_slice(&key.modulus);
            digest_input.extend_from_slice(&(key.exponent.len() as u32).to_be_bytes());
            digest_input.extend_from_slice(&key.exponent);
            if let Some(pin) = key.cert_sha256 {
                digest_input.push(1);
                digest_input.extend_from_slice(pin.as_bytes());
            } else {
                digest_input.push(0);
            }
        }
        let document_digest = sha256_bounded(&digest_input, MAX_JWKS_BYTES)
            .map_err(|_| SamlVerificationError::InvalidKeys)?;
        Ok(Self {
            issuer,
            generation,
            keys,
            document_digest,
        })
    }

    /// Exact SAML IdP entityID bound to this key set.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Monotonic operator key generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of admitted RSA public keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the key set is empty (always false for constructed instances).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// SHA-256 digest of the imported key specification.
    #[must_use]
    pub const fn document_digest(&self) -> Sha256Digest {
        self.document_digest
    }

    /// Returns whether any pinned certificate digest matches `cert_digest`.
    #[must_use]
    pub fn contains_cert_pin(&self, cert_digest: Sha256Digest) -> bool {
        self.keys.values().any(|k| {
            k.cert_sha256
                .is_some_and(|pin| constant_time_equal(pin.as_bytes(), cert_digest.as_bytes()))
        })
    }
}

impl fmt::Debug for SamlVerificationKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlVerificationKeys")
            .field("generation", &self.generation)
            .field("key_count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// A SAML 2.0 subject identifier (`<saml:NameID>`).
///
/// Deliberately distinct from OIDC `ClientFacingSubjectId` and ID-JAG
/// `ResourceFacingSubjectId`: a SAML subject is never silently interchangeable
/// with an OIDC subject even if the raw string is identical.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SamlSubjectId(String);

impl SamlSubjectId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SamlSubjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlSubjectId")
            .finish_non_exhaustive()
    }
}

/// An exact SAML-scoped tenant identifier.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SamlTenantId(String);

impl SamlTenantId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SamlTenantId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SamlTenantId")
            .finish_non_exhaustive()
    }
}

/// Caller-owned expectations for verifying one SAML 2.0 assertion.
#[derive(Clone, Copy)]
pub struct SamlAssertionExpectations<'a> {
    /// Expected `<saml:Audience>` URI (e.g. the IdP/SP entity or token-exchange audience).
    pub audience: &'a str,
    /// Expected `<saml:SubjectConfirmationData/@Recipient>` (and outer Response `@Destination` if present).
    pub recipient: &'a str,
    /// Optional expected `@InResponseTo` correlation identifier.
    pub in_response_to: Option<&'a str>,
    /// Expected tenancy mode; `SingleTenant` refuses any tenant attribute.
    pub tenant: TenantExpectation<'a>,
    /// Attribute `@Name` inspected for tenancy (`None` defaults to `"tenant"`).
    pub tenant_attribute_name: Option<&'a str>,
    /// Optional maximum age of `<saml:AuthnStatement/@AuthnInstant>`.
    pub max_authentication_age: Option<Duration>,
    /// Bounded lifetime and clock-skew policy.
    pub time: JwtTimePolicy,
}

/// Verified SAML 2.0 assertion identity facts only.
///
/// Retains no raw XML, no signature bytes, and no bearer-token conversion.
#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedSamlAssertion {
    issuer: String,
    assertion_id: String,
    subject: SamlSubjectId,
    name_id_format: Option<String>,
    audience: String,
    recipient: String,
    in_response_to: Option<String>,
    tenant: Option<SamlTenantId>,
    issue_instant: SystemTime,
    not_before: SystemTime,
    not_on_or_after: SystemTime,
    authn_instant: SystemTime,
    session_index: Option<String>,
    authn_context_class: Option<String>,
    key_id: String,
    key_generation: u64,
    assertion_digest: Sha256Digest,
    raw_xml_digest: Sha256Digest,
}

impl VerifiedSamlAssertion {
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    #[must_use]
    pub fn assertion_id(&self) -> &str {
        &self.assertion_id
    }

    #[must_use]
    pub const fn subject(&self) -> &SamlSubjectId {
        &self.subject
    }

    #[must_use]
    pub fn name_id_format(&self) -> Option<&str> {
        self.name_id_format.as_deref()
    }

    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    #[must_use]
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    #[must_use]
    pub fn in_response_to(&self) -> Option<&str> {
        self.in_response_to.as_deref()
    }

    #[must_use]
    pub const fn tenant(&self) -> Option<&SamlTenantId> {
        self.tenant.as_ref()
    }

    #[must_use]
    pub const fn issue_instant(&self) -> SystemTime {
        self.issue_instant
    }

    #[must_use]
    pub const fn not_before(&self) -> SystemTime {
        self.not_before
    }

    /// Effective expiration (minimum of `<Conditions/@NotOnOrAfter>` and
    /// `<SubjectConfirmationData/@NotOnOrAfter>`).
    #[must_use]
    pub const fn not_on_or_after(&self) -> SystemTime {
        self.not_on_or_after
    }

    #[must_use]
    pub const fn authn_instant(&self) -> SystemTime {
        self.authn_instant
    }

    #[must_use]
    pub fn session_index(&self) -> Option<&str> {
        self.session_index.as_deref()
    }

    #[must_use]
    pub fn authn_context_class(&self) -> Option<&str> {
        self.authn_context_class.as_deref()
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub const fn key_generation(&self) -> u64 {
        self.key_generation
    }

    /// SHA-256 digest of the canonicalized `<saml:Assertion>` bytes (excluding `<ds:Signature>`).
    #[must_use]
    pub const fn assertion_digest(&self) -> Sha256Digest {
        self.assertion_digest
    }

    /// SHA-256 digest of the exact admitted input XML bytes.
    #[must_use]
    pub const fn raw_xml_digest(&self) -> Sha256Digest {
        self.raw_xml_digest
    }
}

impl fmt::Debug for VerifiedSamlAssertion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedSamlAssertion")
            .field("key_generation", &self.key_generation)
            .finish_non_exhaustive()
    }
}

/// Verified facts extracted from a SAML 2.0 `<md:EntityDescriptor>` IdP metadata XML document.
#[derive(Clone, Eq, PartialEq)]
pub struct AdmittedSamlIdpMetadata {
    entity_id: String,
    valid_until: Option<SystemTime>,
    signing_cert_sha256s: Vec<Sha256Digest>,
    single_sign_on_locations: Vec<String>,
    metadata_digest: Sha256Digest,
}

impl AdmittedSamlIdpMetadata {
    #[must_use]
    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    #[must_use]
    pub const fn valid_until(&self) -> Option<SystemTime> {
        self.valid_until
    }

    /// SHA-256 digests of every DER X.509 certificate published under
    /// `<md:KeyDescriptor use="signing">` (or unspecified `use`).
    #[must_use]
    pub fn signing_cert_sha256s(&self) -> &[Sha256Digest] {
        &self.signing_cert_sha256s
    }

    /// HTTPS SingleSignOnService `Location` URLs declared in the IdP metadata.
    #[must_use]
    pub fn single_sign_on_locations(&self) -> &[String] {
        &self.single_sign_on_locations
    }

    /// Exact SHA-256 digest of the raw metadata document bytes.
    #[must_use]
    pub const fn metadata_digest(&self) -> Sha256Digest {
        self.metadata_digest
    }
}

impl fmt::Debug for AdmittedSamlIdpMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmittedSamlIdpMetadata")
            .field("signing_certs", &self.signing_cert_sha256s.len())
            .field("sso_locations", &self.single_sign_on_locations.len())
            .finish_non_exhaustive()
    }
}

/// Parses and validates a SAML 2.0 `<md:EntityDescriptor>` IdP metadata document
/// with zero-XXE XML parsing, exact `entityID` pinning, optional `validUntil`
/// freshness check, and signing certificate SHA-256 extraction.
pub fn admit_saml_idp_metadata(
    xml: &[u8],
    expected_entity_id: &str,
    now: SystemTime,
) -> Result<AdmittedSamlIdpMetadata, SamlVerificationError> {
    validate_saml_entity_id(expected_entity_id)?;
    if xml.is_empty() || xml.len() > MAX_SAML_METADATA_BYTES {
        return Err(SamlVerificationError::TooLarge);
    }
    let metadata_digest = sha256_bounded(xml, MAX_SAML_METADATA_BYTES)
        .map_err(|_| SamlVerificationError::TooLarge)?;
    let root = parse_xml_strict(xml, MAX_SAML_METADATA_BYTES)?;
    if !root.is_element(NS_SAML2_METADATA, "EntityDescriptor") {
        return Err(SamlVerificationError::InvalidStructure);
    }
    let entity_id = root
        .attr(None, "entityID")
        .ok_or(SamlVerificationError::InvalidClaims)?;
    if entity_id != expected_entity_id {
        return Err(SamlVerificationError::BindingMismatch);
    }
    let valid_until = if let Some(raw_valid_until) = root.attr(None, "validUntil") {
        let parsed = parse_rfc3339_utc(raw_valid_until)?;
        if now >= parsed {
            return Err(SamlVerificationError::Expired);
        }
        Some(parsed)
    } else {
        None
    };

    let idp_descriptors: Vec<&XmlElement> = root
        .child_elements_named(NS_SAML2_METADATA, "IDPSSODescriptor")
        .collect();
    if idp_descriptors.len() != 1 {
        return Err(SamlVerificationError::InvalidStructure);
    }
    let idp = idp_descriptors[0];
    let protocols = idp
        .attr(None, "protocolSupportEnumeration")
        .ok_or(SamlVerificationError::InvalidClaims)?;
    if !protocols
        .split_ascii_whitespace()
        .any(|p| p == NS_SAML2_PROTOCOL)
    {
        return Err(SamlVerificationError::InvalidClaims);
    }

    let mut signing_cert_sha256s = Vec::new();
    for kd in idp.child_elements_named(NS_SAML2_METADATA, "KeyDescriptor") {
        match kd.attr(None, "use") {
            None | Some("signing") => {}
            Some("encryption") => continue,
            Some(_) => return Err(SamlVerificationError::InvalidClaims),
        }
        for key_info in kd.child_elements_named(NS_XMLDSIG, "KeyInfo") {
            for x509_data in key_info.child_elements_named(NS_XMLDSIG, "X509Data") {
                for cert_el in x509_data.child_elements_named(NS_XMLDSIG, "X509Certificate") {
                    let der = decode_xml_base64(&cert_el.text_content()?, MAX_SAML_CERT_DER_BYTES)?;
                    if der.is_empty() {
                        return Err(SamlVerificationError::InvalidClaims);
                    }
                    let digest = sha256_bounded(&der, MAX_SAML_CERT_DER_BYTES)
                        .map_err(|_| SamlVerificationError::InvalidClaims)?;
                    if !signing_cert_sha256s.contains(&digest) {
                        signing_cert_sha256s.push(digest);
                    }
                }
            }
        }
    }
    if signing_cert_sha256s.is_empty() {
        return Err(SamlVerificationError::InvalidClaims);
    }

    let mut single_sign_on_locations = Vec::new();
    for sso in idp.child_elements_named(NS_SAML2_METADATA, "SingleSignOnService") {
        let Some(location) = sso.attr(None, "Location") else {
            return Err(SamlVerificationError::InvalidClaims);
        };
        validate_https_endpoint(location)?;
        if !single_sign_on_locations.iter().any(|l| l == location) {
            single_sign_on_locations.push(location.to_owned());
        }
    }

    Ok(AdmittedSamlIdpMetadata {
        entity_id: entity_id.to_owned(),
        valid_until,
        signing_cert_sha256s,
        single_sign_on_locations,
        metadata_digest,
    })
}

/// Cryptographically and semantically verifies a standalone `<saml:Assertion>`
/// XML document (refusing enclosing `<samlp:Response>` envelopes), suitable for
/// RFC 7522 / RFC 8693 `subject_token_type=urn:ietf:params:oauth:token-type:saml2`.
pub fn verify_standalone_saml_assertion(
    xml: &[u8],
    keys: &SamlVerificationKeys,
    expectations: &SamlAssertionExpectations<'_>,
    now: SystemTime,
) -> Result<VerifiedSamlAssertion, SamlVerificationError> {
    verify_saml_assertion_inner(xml, keys, expectations, now, false)
}

/// Cryptographically and semantically verifies a signed SAML 2.0 assertion
/// (`<saml:Assertion>` or a `<samlp:Response>` containing exactly one directly
/// signed `<saml:Assertion>`).
pub fn verify_saml_assertion(
    xml: &[u8],
    keys: &SamlVerificationKeys,
    expectations: &SamlAssertionExpectations<'_>,
    now: SystemTime,
) -> Result<VerifiedSamlAssertion, SamlVerificationError> {
    verify_saml_assertion_inner(xml, keys, expectations, now, true)
}

fn verify_saml_assertion_inner(
    xml: &[u8],
    keys: &SamlVerificationKeys,
    expectations: &SamlAssertionExpectations<'_>,
    now: SystemTime,
    allow_response_envelope: bool,
) -> Result<VerifiedSamlAssertion, SamlVerificationError> {
    validate_saml_expectations(expectations)?;
    if xml.is_empty() || xml.len() > MAX_SAML_ASSERTION_BYTES {
        return Err(SamlVerificationError::TooLarge);
    }
    let raw_xml_digest = sha256_bounded(xml, MAX_SAML_ASSERTION_BYTES)
        .map_err(|_| SamlVerificationError::TooLarge)?;
    let root = parse_xml_strict(xml, MAX_SAML_ASSERTION_BYTES)?;

    // Global anti-XSW count: there must be EXACTLY ONE <saml:Assertion> in the
    // entire XML tree, and ZERO <saml:EncryptedAssertion> or <ds:Object>.
    if count_descendants_named(&root, NS_SAML2_ASSERTION, "EncryptedAssertion") > 0 {
        return Err(SamlVerificationError::InvalidStructure);
    }
    if count_descendants_named(&root, NS_XMLDSIG, "Object") > 0 {
        return Err(SamlVerificationError::InvalidStructure);
    }
    if count_descendants_named(&root, NS_SAML2_ASSERTION, "Assertion") != 1 {
        return Err(SamlVerificationError::InvalidStructure);
    }

    // Extract the unique Assertion and validate any enclosing <samlp:Response>.
    let (assertion, outer_in_response_to) = if root.is_element(NS_SAML2_ASSERTION, "Assertion") {
        (&root, None)
    } else if allow_response_envelope && root.is_element(NS_SAML2_PROTOCOL, "Response") {
        let outer_irt = validate_outer_response(&root, keys, expectations, now)?;
        let mut direct_assertions = root.child_elements_named(NS_SAML2_ASSERTION, "Assertion");
        let Some(assertion) = direct_assertions.next() else {
            return Err(SamlVerificationError::InvalidStructure);
        };
        if direct_assertions.next().is_some() {
            return Err(SamlVerificationError::InvalidStructure);
        }
        (assertion, outer_irt)
    } else {
        return Err(SamlVerificationError::InvalidStructure);
    };

    // Validate Assertion envelope attributes.
    if assertion.attr(None, "Version") != Some("2.0") {
        return Err(SamlVerificationError::InvalidClaims);
    }
    let assertion_id = assertion
        .attr(None, "ID")
        .filter(|id| !id.is_empty() && id.len() <= MAX_SAML_ASSERTION_ID_BYTES)
        .ok_or(SamlVerificationError::InvalidClaims)?;
    let issue_instant = parse_rfc3339_utc(
        assertion
            .attr(None, "IssueInstant")
            .ok_or(SamlVerificationError::InvalidTime)?,
    )?;

    // Locate the single direct enveloped <ds:Signature> on <saml:Assertion>.
    if count_descendants_named(assertion, NS_XMLDSIG, "Signature") != 1 {
        return Err(SamlVerificationError::InvalidStructure);
    }
    let mut sig_child_index = None;
    for (idx, child) in assertion.children.iter().enumerate() {
        if let XmlNode::Element(el) = child {
            if el.is_element(NS_XMLDSIG, "Signature") {
                if sig_child_index.is_some() {
                    return Err(SamlVerificationError::InvalidStructure);
                }
                sig_child_index = Some(idx);
            }
        }
    }
    let sig_idx = sig_child_index.ok_or(SamlVerificationError::InvalidStructure)?;
    let XmlNode::Element(signature_el) = &assertion.children[sig_idx] else {
        return Err(SamlVerificationError::InvalidStructure);
    };

    // Cryptographically verify DigestValue (over Exc-C14N assertion minus Signature)
    // and SignatureValue (over Exc-C14N SignedInfo with ring RSA-SHA256).
    let (matched_key_id, assertion_digest) =
        verify_enveloped_xml_signature(assertion, sig_idx, signature_el, assertion_id, keys)?;

    // Verify <saml:Issuer> (SAML 2.0 Core §2.2.5: Format, if present, must be entity).
    let issuer_el = single_child_element(assertion, NS_SAML2_ASSERTION, "Issuer")?;
    if let Some(format_attr) = issuer_el.attr(None, "Format") {
        if format_attr != "urn:oasis:names:tc:SAML:2.0:nameid-format:entity" {
            return Err(SamlVerificationError::InvalidClaims);
        }
    }
    let issuer = issuer_el.text_content()?;
    if issuer != keys.issuer() {
        return Err(SamlVerificationError::BindingMismatch);
    }

    // Verify <saml:Subject> -> <saml:NameID> + bearer <saml:SubjectConfirmation>.
    let subject_el = single_child_element(assertion, NS_SAML2_ASSERTION, "Subject")?;
    let name_id_el = single_child_element(subject_el, NS_SAML2_ASSERTION, "NameID")?;
    let subject_text = name_id_el.text_content()?;
    if subject_text.is_empty()
        || subject_text.len() > MAX_SAML_SUBJECT_BYTES
        || subject_text.chars().any(char::is_control)
        || subject_text.trim() != subject_text
    {
        return Err(SamlVerificationError::InvalidClaims);
    }
    let name_id_format = name_id_el.attr(None, "Format").map(str::to_owned);

    let (confirmation_not_before, confirmation_not_on_or_after, in_response_to) =
        validate_subject_confirmation(subject_el, expectations, issue_instant, now)?;
    if let (Some(outer), Some(inner)) = (outer_in_response_to, in_response_to.as_deref()) {
        if outer != inner {
            return Err(SamlVerificationError::BindingMismatch);
        }
    }

    // Verify <saml:Conditions> -> NotBefore, NotOnOrAfter, AudienceRestriction.
    let conditions_el = single_child_element(assertion, NS_SAML2_ASSERTION, "Conditions")?;
    let (conditions_not_before, conditions_not_on_or_after) =
        validate_conditions(conditions_el, expectations, issue_instant, now)?;

    let not_before =
        confirmation_not_before.map_or(conditions_not_before, |cnb| conditions_not_before.max(cnb));
    let effective_not_on_or_after = conditions_not_on_or_after.min(confirmation_not_on_or_after);
    if effective_not_on_or_after <= not_before {
        return Err(SamlVerificationError::InvalidTime);
    }

    // Verify <saml:AuthnStatement>.
    let (authn_instant, session_index, authn_context_class) =
        validate_authn_statement(assertion, expectations, now)?;

    // Verify tenancy attribute against TenantExpectation.
    let tenant = validate_tenant_attribute(assertion, expectations)?;

    Ok(VerifiedSamlAssertion {
        issuer,
        assertion_id: assertion_id.to_owned(),
        subject: SamlSubjectId(subject_text),
        name_id_format,
        audience: expectations.audience.to_owned(),
        recipient: expectations.recipient.to_owned(),
        in_response_to,
        tenant,
        issue_instant,
        not_before,
        not_on_or_after: effective_not_on_or_after,
        authn_instant,
        session_index,
        authn_context_class,
        key_id: matched_key_id,
        key_generation: keys.generation(),
        assertion_digest,
        raw_xml_digest,
    })
}

fn validate_outer_response<'a>(
    response: &'a XmlElement,
    keys: &SamlVerificationKeys,
    expectations: &SamlAssertionExpectations<'_>,
    now: SystemTime,
) -> Result<Option<&'a str>, SamlVerificationError> {
    if response.attr(None, "Version") != Some("2.0") {
        return Err(SamlVerificationError::InvalidClaims);
    }
    if response
        .attr(None, "ID")
        .is_none_or(|id| id.is_empty() || id.len() > MAX_SAML_ASSERTION_ID_BYTES)
    {
        return Err(SamlVerificationError::InvalidClaims);
    }
    let response_issue = parse_rfc3339_utc(
        response
            .attr(None, "IssueInstant")
            .ok_or(SamlVerificationError::InvalidTime)?,
    )?;
    check_not_future(response_issue, expectations.time.clock_skew(), now)?;

    if let Some(dest) = response.attr(None, "Destination") {
        if dest != expectations.recipient {
            return Err(SamlVerificationError::BindingMismatch);
        }
    }
    let response_irt = response.attr(None, "InResponseTo");
    if let Some(irt) = response_irt {
        if irt.is_empty()
            || irt.len() > MAX_SAML_ASSERTION_ID_BYTES
            || irt.trim() != irt
            || irt.chars().any(char::is_control)
        {
            return Err(SamlVerificationError::InvalidClaims);
        }
    }
    if let Some(expected_irt) = expectations.in_response_to {
        if response_irt != Some(expected_irt) {
            return Err(SamlVerificationError::BindingMismatch);
        }
    }
    let mut issuers = response.child_elements_named(NS_SAML2_ASSERTION, "Issuer");
    if let Some(issuer_el) = issuers.next() {
        if issuers.next().is_some() {
            return Err(SamlVerificationError::InvalidStructure);
        }
        if let Some(format_attr) = issuer_el.attr(None, "Format") {
            if format_attr != "urn:oasis:names:tc:SAML:2.0:nameid-format:entity" {
                return Err(SamlVerificationError::InvalidClaims);
            }
        }
        if issuer_el.text_content()? != keys.issuer() {
            return Err(SamlVerificationError::BindingMismatch);
        }
    }
    let status = single_child_element(response, NS_SAML2_PROTOCOL, "Status")?;
    let status_code = single_child_element(status, NS_SAML2_PROTOCOL, "StatusCode")?;
    if status_code.attr(None, "Value") != Some(SAML2_STATUS_SUCCESS) {
        return Err(SamlVerificationError::InvalidClaims);
    }
    Ok(response_irt)
}

fn verify_enveloped_xml_signature(
    assertion: &XmlElement,
    sig_child_index: usize,
    signature_el: &XmlElement,
    assertion_id: &str,
    keys: &SamlVerificationKeys,
) -> Result<(String, Sha256Digest), SamlVerificationError> {
    // Only SignedInfo, SignatureValue, and optional KeyInfo are allowed direct children
    // (no unexpected elements or non-whitespace text).
    ensure_no_non_ws_text(signature_el)?;
    for child in &signature_el.children {
        if let XmlNode::Element(el) = child {
            let allowed = el.is_element(NS_XMLDSIG, "SignedInfo")
                || el.is_element(NS_XMLDSIG, "SignatureValue")
                || el.is_element(NS_XMLDSIG, "KeyInfo");
            if !allowed {
                return Err(SamlVerificationError::InvalidStructure);
            }
        }
    }
    let signed_info = single_child_element(signature_el, NS_XMLDSIG, "SignedInfo")?;
    let sig_value_el = single_child_element(signature_el, NS_XMLDSIG, "SignatureValue")?;
    ensure_no_non_ws_text(signed_info)?;

    // Only CanonicalizationMethod, SignatureMethod, and Reference are allowed inside SignedInfo.
    for child in signed_info.child_elements() {
        let allowed = child.is_element(NS_XMLDSIG, "CanonicalizationMethod")
            || child.is_element(NS_XMLDSIG, "SignatureMethod")
            || child.is_element(NS_XMLDSIG, "Reference");
        if !allowed {
            return Err(SamlVerificationError::InvalidStructure);
        }
    }

    // Check CanonicalizationMethod == xml-exc-c14n#
    let c14n_method = single_child_element(signed_info, NS_XMLDSIG, "CanonicalizationMethod")?;
    if c14n_method.attr(None, "Algorithm") != Some(NS_EXC_C14N) {
        return Err(SamlVerificationError::UnsupportedAlgorithm);
    }
    let signed_info_inclusive = parse_inclusive_namespaces(c14n_method)?;

    // Check SignatureMethod == rsa-sha256 with no unexpected parameter children.
    let sig_method = single_child_element(signed_info, NS_XMLDSIG, "SignatureMethod")?;
    if sig_method.attr(None, "Algorithm") != Some(ALG_RSA_SHA256)
        || sig_method.child_elements().next().is_some()
    {
        return Err(SamlVerificationError::UnsupportedAlgorithm);
    }

    // Check single Reference targeting exactly #<assertion_id>
    let reference = single_child_element(signed_info, NS_XMLDSIG, "Reference")?;
    ensure_no_non_ws_text(reference)?;
    for child in reference.child_elements() {
        let allowed = child.is_element(NS_XMLDSIG, "Transforms")
            || child.is_element(NS_XMLDSIG, "DigestMethod")
            || child.is_element(NS_XMLDSIG, "DigestValue");
        if !allowed {
            return Err(SamlVerificationError::InvalidStructure);
        }
    }
    let expected_uri = format!("#{assertion_id}");
    if reference.attr(None, "URI") != Some(expected_uri.as_str()) {
        return Err(SamlVerificationError::InvalidStructure);
    }

    // Check Transforms: MUST contain exactly [enveloped-signature, xml-exc-c14n#] in order.
    let transforms_el = single_child_element(reference, NS_XMLDSIG, "Transforms")?;
    ensure_no_non_ws_text(transforms_el)?;
    let transform_children: Vec<&XmlElement> = transforms_el.child_elements().collect();
    if transform_children.len() != 2
        || !transform_children[0].is_element(NS_XMLDSIG, "Transform")
        || !transform_children[1].is_element(NS_XMLDSIG, "Transform")
        || transform_children[0].attr(None, "Algorithm") != Some(ALG_ENVELOPED_SIGNATURE)
        || transform_children[0].child_elements().next().is_some()
        || transform_children[1].attr(None, "Algorithm") != Some(NS_EXC_C14N)
    {
        return Err(SamlVerificationError::UnsupportedAlgorithm);
    }
    let assertion_inclusive = parse_inclusive_namespaces(transform_children[1])?;

    // Check DigestMethod == sha256 with no unexpected parameter children.
    let digest_method = single_child_element(reference, NS_XMLDSIG, "DigestMethod")?;
    if digest_method.attr(None, "Algorithm") != Some(ALG_SHA256)
        || digest_method.child_elements().next().is_some()
    {
        return Err(SamlVerificationError::UnsupportedAlgorithm);
    }
    let digest_value_el = single_child_element(reference, NS_XMLDSIG, "DigestValue")?;
    let expected_digest = decode_xml_base64(&digest_value_el.text_content()?, 64)?;
    if expected_digest.len() != 32 {
        return Err(SamlVerificationError::InvalidDigest);
    }

    // Step 1: Canonicalize <saml:Assertion> with <ds:Signature> excised, and verify SHA-256.
    let c14n_assertion =
        canonicalize_exc_c14n(assertion, &assertion_inclusive, Some(sig_child_index))?;
    let actual_digest = sha256_bounded(&c14n_assertion, MAX_C14N_OUTPUT_BYTES)
        .map_err(|_| SamlVerificationError::TooLarge)?;
    if !constant_time_equal(actual_digest.as_bytes(), &expected_digest) {
        return Err(SamlVerificationError::InvalidDigest);
    }

    // Step 2: Canonicalize <ds:SignedInfo> and verify RSA-SHA256 signature with trusted keys.
    let c14n_signed_info = canonicalize_exc_c14n(signed_info, &signed_info_inclusive, None)?;
    let sig_bytes = decode_xml_base64(&sig_value_el.text_content()?, MAX_JWS_SIGNATURE_BYTES)?;
    if sig_bytes.is_empty() {
        return Err(SamlVerificationError::InvalidSignature);
    }

    // Inspect optional <ds:KeyInfo> for KeyName and/or X509Certificate pin.
    let (hint_key_name, wire_cert_sha256) = extract_key_info_hints(signature_el)?;

    if let Some(ref kid) = hint_key_name {
        let key = keys
            .keys
            .get(kid)
            .ok_or(SamlVerificationError::KeyMismatch)?;
        verify_cert_pin(key, wire_cert_sha256)?;
        verify_rsa_sha256(key, &c14n_signed_info, &sig_bytes)?;
        return Ok((kid.clone(), actual_digest));
    }

    // When no KeyName is present, try candidate trusted keys matching any pinned cert digest.
    let mut matched_pin_key = false;
    for (kid, key) in &keys.keys {
        if verify_cert_pin(key, wire_cert_sha256).is_err() {
            continue;
        }
        matched_pin_key = true;
        if verify_rsa_sha256(key, &c14n_signed_info, &sig_bytes).is_ok() {
            return Ok((kid.clone(), actual_digest));
        }
    }
    if !matched_pin_key {
        return Err(SamlVerificationError::KeyMismatch);
    }
    Err(SamlVerificationError::InvalidSignature)
}

fn verify_cert_pin(
    key: &SamlAdmittedKey,
    wire_cert_sha256: Option<Sha256Digest>,
) -> Result<(), SamlVerificationError> {
    if let Some(expected_pin) = key.cert_sha256 {
        let Some(actual_cert) = wire_cert_sha256 else {
            return Err(SamlVerificationError::KeyMismatch);
        };
        if !constant_time_equal(expected_pin.as_bytes(), actual_cert.as_bytes()) {
            return Err(SamlVerificationError::KeyMismatch);
        }
    }
    Ok(())
}

fn verify_rsa_sha256(
    key: &SamlAdmittedKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SamlVerificationError> {
    RsaPublicKeyComponents {
        n: key.modulus.as_slice(),
        e: key.exponent.as_slice(),
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
    .map_err(|_| SamlVerificationError::InvalidSignature)
}

fn extract_key_info_hints(
    signature_el: &XmlElement,
) -> Result<(Option<String>, Option<Sha256Digest>), SamlVerificationError> {
    let mut key_infos = signature_el.child_elements_named(NS_XMLDSIG, "KeyInfo");
    let Some(key_info) = key_infos.next() else {
        return Ok((None, None));
    };
    if key_infos.next().is_some() {
        return Err(SamlVerificationError::InvalidStructure);
    }
    ensure_no_non_ws_text(key_info)?;
    let mut key_name = None;
    let mut cert_sha256 = None;
    let mut saw_x509_data = false;
    for child in key_info.child_elements() {
        if child.is_element(NS_XMLDSIG, "KeyName") {
            if key_name.is_some() {
                return Err(SamlVerificationError::InvalidStructure);
            }
            let text = child.text_content()?;
            if text.is_empty()
                || text.len() > MAX_KID_BYTES
                || text.trim() != text
                || text.chars().any(char::is_control)
            {
                return Err(SamlVerificationError::KeyMismatch);
            }
            key_name = Some(text);
        } else if child.is_element(NS_XMLDSIG, "X509Data") {
            if saw_x509_data {
                return Err(SamlVerificationError::InvalidStructure);
            }
            saw_x509_data = true;
            ensure_no_non_ws_text(child)?;
            for x509_child in child.child_elements() {
                if !x509_child.is_element(NS_XMLDSIG, "X509Certificate") {
                    return Err(SamlVerificationError::InvalidStructure);
                }
                if cert_sha256.is_some() {
                    return Err(SamlVerificationError::InvalidStructure);
                }
                let der = decode_xml_base64(&x509_child.text_content()?, MAX_SAML_CERT_DER_BYTES)?;
                if der.is_empty() {
                    return Err(SamlVerificationError::KeyMismatch);
                }
                cert_sha256 = Some(
                    sha256_bounded(&der, MAX_SAML_CERT_DER_BYTES)
                        .map_err(|_| SamlVerificationError::KeyMismatch)?,
                );
            }
            if cert_sha256.is_none() {
                return Err(SamlVerificationError::InvalidStructure);
            }
        } else {
            // Refuse RetrievalMethod, KeyValue, or any unpinned/unexpected KeyInfo child.
            return Err(SamlVerificationError::InvalidStructure);
        }
    }
    Ok((key_name, cert_sha256))
}

fn parse_inclusive_namespaces(
    parent: &XmlElement,
) -> Result<BTreeSet<String>, SamlVerificationError> {
    let mut prefixes = BTreeSet::new();
    let mut found = false;
    for child in parent.child_elements() {
        if child.is_element(NS_EXC_C14N, "InclusiveNamespaces") {
            if found {
                return Err(SamlVerificationError::InvalidStructure);
            }
            found = true;
            if let Some(list) = child.attr(None, "PrefixList") {
                for token in list.split_ascii_whitespace() {
                    if token == "#default" {
                        prefixes.insert(String::new());
                    } else {
                        prefixes.insert(token.to_owned());
                    }
                }
            }
        } else {
            return Err(SamlVerificationError::UnsupportedAlgorithm);
        }
    }
    Ok(prefixes)
}

fn validate_subject_confirmation(
    subject_el: &XmlElement,
    expectations: &SamlAssertionExpectations<'_>,
    issue_instant: SystemTime,
    now: SystemTime,
) -> Result<(Option<SystemTime>, SystemTime, Option<String>), SamlVerificationError> {
    let mut bearer_match: Option<(Option<SystemTime>, SystemTime, Option<String>)> = None;
    for confirmation in subject_el.child_elements_named(NS_SAML2_ASSERTION, "SubjectConfirmation") {
        if confirmation.attr(None, "Method") != Some(SAML2_CM_BEARER) {
            continue;
        }
        if bearer_match.is_some() {
            return Err(SamlVerificationError::InvalidStructure);
        }
        let data =
            single_child_element(confirmation, NS_SAML2_ASSERTION, "SubjectConfirmationData")?;
        let recipient = data
            .attr(None, "Recipient")
            .ok_or(SamlVerificationError::BindingMismatch)?;
        if recipient != expectations.recipient {
            return Err(SamlVerificationError::BindingMismatch);
        }
        let not_on_or_after = parse_rfc3339_utc(
            data.attr(None, "NotOnOrAfter")
                .ok_or(SamlVerificationError::InvalidTime)?,
        )?;
        check_not_expired(not_on_or_after, expectations.time.clock_skew(), now)?;
        check_lifetime(
            issue_instant,
            not_on_or_after,
            expectations.time.max_lifetime(),
        )?;
        let confirmation_not_before = if let Some(not_before) = data.attr(None, "NotBefore") {
            let nb = parse_rfc3339_utc(not_before)?;
            check_not_future(nb, expectations.time.clock_skew(), now)?;
            if nb >= not_on_or_after {
                return Err(SamlVerificationError::InvalidTime);
            }
            Some(nb)
        } else {
            None
        };
        let irt = data.attr(None, "InResponseTo").map(str::to_owned);
        if let Some(ref value) = irt {
            if value.is_empty()
                || value.len() > MAX_SAML_ASSERTION_ID_BYTES
                || value.trim() != value
                || value.chars().any(char::is_control)
            {
                return Err(SamlVerificationError::InvalidClaims);
            }
        }
        if let Some(expected_irt) = expectations.in_response_to {
            if irt.as_deref() != Some(expected_irt) {
                return Err(SamlVerificationError::BindingMismatch);
            }
        }
        bearer_match = Some((confirmation_not_before, not_on_or_after, irt));
    }
    bearer_match.ok_or(SamlVerificationError::InvalidClaims)
}

fn validate_conditions(
    conditions_el: &XmlElement,
    expectations: &SamlAssertionExpectations<'_>,
    issue_instant: SystemTime,
    now: SystemTime,
) -> Result<(SystemTime, SystemTime), SamlVerificationError> {
    let not_before = parse_rfc3339_utc(
        conditions_el
            .attr(None, "NotBefore")
            .ok_or(SamlVerificationError::InvalidTime)?,
    )?;
    let not_on_or_after = parse_rfc3339_utc(
        conditions_el
            .attr(None, "NotOnOrAfter")
            .ok_or(SamlVerificationError::InvalidTime)?,
    )?;
    check_not_future(issue_instant, expectations.time.clock_skew(), now)?;
    check_not_future(not_before, expectations.time.clock_skew(), now)?;
    check_not_expired(not_on_or_after, expectations.time.clock_skew(), now)?;
    check_lifetime(
        not_before,
        not_on_or_after,
        expectations.time.max_lifetime(),
    )?;

    // SAML 2.0 Core §2.5.1.1: fail closed on any unimplemented condition element
    // or smuggled non-whitespace text inside Conditions / AudienceRestriction.
    ensure_no_non_ws_text(conditions_el)?;
    let mut saw_restriction = false;
    for child in conditions_el.child_elements() {
        if !child.is_element(NS_SAML2_ASSERTION, "AudienceRestriction") {
            return Err(SamlVerificationError::InvalidClaims);
        }
        ensure_no_non_ws_text(child)?;
        saw_restriction = true;
        let mut matched = false;
        for aud in child.child_elements() {
            if !aud.is_element(NS_SAML2_ASSERTION, "Audience") {
                return Err(SamlVerificationError::InvalidStructure);
            }
            if aud.text_content()? == expectations.audience {
                matched = true;
            }
        }
        if !matched {
            return Err(SamlVerificationError::BindingMismatch);
        }
    }
    if !saw_restriction {
        return Err(SamlVerificationError::BindingMismatch);
    }
    Ok((not_before, not_on_or_after))
}

fn validate_authn_statement(
    assertion: &XmlElement,
    expectations: &SamlAssertionExpectations<'_>,
    now: SystemTime,
) -> Result<(SystemTime, Option<String>, Option<String>), SamlVerificationError> {
    let mut earliest_authn_instant: Option<SystemTime> = None;
    let mut first_session_index: Option<String> = None;
    let mut first_authn_context_class: Option<String> = None;
    for authn_el in assertion.child_elements_named(NS_SAML2_ASSERTION, "AuthnStatement") {
        let authn_instant = parse_rfc3339_utc(
            authn_el
                .attr(None, "AuthnInstant")
                .ok_or(SamlVerificationError::InvalidTime)?,
        )?;
        check_not_future(authn_instant, expectations.time.clock_skew(), now)?;
        if let Some(max_age) = expectations.max_authentication_age {
            let max_valid = authn_instant
                .checked_add(max_age)
                .and_then(|t| t.checked_add(expectations.time.clock_skew()))
                .ok_or(SamlVerificationError::InvalidTime)?;
            if now > max_valid {
                return Err(SamlVerificationError::AuthenticationTooOld);
            }
        }
        let session_index = authn_el.attr(None, "SessionIndex");
        if let Some(idx) = session_index {
            if idx.is_empty()
                || idx.len() > MAX_SAML_ASSERTION_ID_BYTES
                || idx.trim() != idx
                || idx.chars().any(char::is_control)
            {
                return Err(SamlVerificationError::InvalidClaims);
            }
        }
        let context_class = authn_el
            .child_elements_named(NS_SAML2_ASSERTION, "AuthnContext")
            .next()
            .and_then(|ctx| {
                ctx.child_elements_named(NS_SAML2_ASSERTION, "AuthnContextClassRef")
                    .next()
            })
            .map(XmlElement::text_content)
            .transpose()?;
        if earliest_authn_instant.is_none() {
            first_session_index = session_index.map(str::to_owned);
            first_authn_context_class = context_class;
        }
        earliest_authn_instant = Some(match earliest_authn_instant {
            Some(prev) => prev.min(authn_instant),
            None => authn_instant,
        });
    }
    let authn_instant = earliest_authn_instant.ok_or(SamlVerificationError::InvalidClaims)?;
    Ok((
        authn_instant,
        first_session_index,
        first_authn_context_class,
    ))
}

fn validate_tenant_attribute(
    assertion: &XmlElement,
    expectations: &SamlAssertionExpectations<'_>,
) -> Result<Option<SamlTenantId>, SamlVerificationError> {
    let attr_name = expectations
        .tenant_attribute_name
        .unwrap_or(DEFAULT_TENANT_ATTRIBUTE_NAME);
    let mut values: Vec<String> = Vec::new();
    for stmt in assertion.child_elements_named(NS_SAML2_ASSERTION, "AttributeStatement") {
        for attr in stmt.child_elements_named(NS_SAML2_ASSERTION, "Attribute") {
            if attr.attr(None, "Name") == Some(attr_name) {
                for val in attr.child_elements_named(NS_SAML2_ASSERTION, "AttributeValue") {
                    values.push(val.text_content()?);
                }
            }
        }
    }
    match expectations.tenant {
        TenantExpectation::SingleTenant => {
            if !values.is_empty() {
                return Err(SamlVerificationError::BindingMismatch);
            }
            Ok(None)
        }
        TenantExpectation::Exact(expected) => {
            if values.len() != 1 || values[0] != expected {
                return Err(SamlVerificationError::BindingMismatch);
            }
            Ok(Some(SamlTenantId(expected.to_owned())))
        }
    }
}

/// Validates SAML assertion expectations (audience, HTTPS recipient, tenant,
/// attribute name, and optional `InResponseTo`) eagerly.
pub fn validate_saml_expectations(
    expectations: &SamlAssertionExpectations<'_>,
) -> Result<(), SamlVerificationError> {
    validate_saml_entity_id(expectations.audience)?;
    validate_https_endpoint(expectations.recipient)?;
    if let Some(irt) = expectations.in_response_to {
        if irt.is_empty()
            || irt.len() > MAX_SAML_ASSERTION_ID_BYTES
            || irt.chars().any(char::is_control)
            || irt.trim() != irt
        {
            return Err(SamlVerificationError::InvalidConfiguration);
        }
    }
    if let TenantExpectation::Exact(tenant) = expectations.tenant {
        if tenant.is_empty()
            || tenant.len() > MAX_ENTERPRISE_TENANT_BYTES
            || tenant.trim() != tenant
            || tenant.chars().any(char::is_control)
        {
            return Err(SamlVerificationError::InvalidConfiguration);
        }
    }
    if let Some(name) = expectations.tenant_attribute_name {
        if name.is_empty()
            || name.len() > MAX_ENTERPRISE_IDENTIFIER_BYTES
            || name.chars().any(char::is_control)
        {
            return Err(SamlVerificationError::InvalidConfiguration);
        }
    }
    Ok(())
}

/// Validates a SAML entity identifier: either a canonical HTTPS URL (no userinfo,
/// query, or fragment) or a bounded printable `urn:` URI.
pub fn validate_saml_entity_id(value: &str) -> Result<(), SamlVerificationError> {
    if value.is_empty()
        || value.len() > MAX_ENTERPRISE_IDENTIFIER_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(SamlVerificationError::InvalidConfiguration);
    }
    if value.starts_with("https://") {
        let url = CanonicalHttpUrl::parse(value)
            .map_err(|_| SamlVerificationError::InvalidConfiguration)?;
        let canonical = url.as_str();
        let spelling_matches = canonical == value
            || (!value.ends_with('/') && canonical.strip_suffix('/') == Some(value));
        if !canonical.starts_with("https://")
            || !spelling_matches
            || url.has_syntax_violation()
            || url.has_userinfo()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(SamlVerificationError::InvalidConfiguration);
        }
        return Ok(());
    }
    if let Some(rest) = value.strip_prefix("urn:") {
        let mut parts = rest.splitn(2, ':');
        let nid = parts.next().unwrap_or("");
        let nss = parts.next().unwrap_or("");
        if !nid.is_empty()
            && !nss.is_empty()
            && value.bytes().all(|b| {
                (0x21..=0x7e).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'\\')
            })
        {
            return Ok(());
        }
    }
    Err(SamlVerificationError::InvalidConfiguration)
}

fn validate_https_endpoint(value: &str) -> Result<(), SamlVerificationError> {
    if value.is_empty()
        || value.len() > MAX_ENTERPRISE_IDENTIFIER_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(SamlVerificationError::InvalidConfiguration);
    }
    let url =
        CanonicalHttpUrl::parse(value).map_err(|_| SamlVerificationError::InvalidConfiguration)?;
    if !url.as_str().starts_with("https://")
        || url.as_str() != value
        || url.has_syntax_violation()
        || url.has_userinfo()
        || url.fragment().is_some()
    {
        return Err(SamlVerificationError::InvalidConfiguration);
    }
    Ok(())
}

fn check_not_future(
    instant: SystemTime,
    skew: Duration,
    now: SystemTime,
) -> Result<(), SamlVerificationError> {
    let latest = now
        .checked_add(skew)
        .ok_or(SamlVerificationError::InvalidTime)?;
    if instant > latest {
        return Err(SamlVerificationError::NotYetValid);
    }
    Ok(())
}

fn check_not_expired(
    expiry: SystemTime,
    skew: Duration,
    now: SystemTime,
) -> Result<(), SamlVerificationError> {
    let earliest_valid = now.checked_sub(skew).unwrap_or(UNIX_EPOCH);
    if expiry <= earliest_valid {
        return Err(SamlVerificationError::Expired);
    }
    Ok(())
}

fn check_lifetime(
    start: SystemTime,
    end: SystemTime,
    max_lifetime: Duration,
) -> Result<(), SamlVerificationError> {
    let duration = end
        .duration_since(start)
        .map_err(|_| SamlVerificationError::InvalidTime)?;
    if duration.is_zero() || duration > max_lifetime {
        return Err(SamlVerificationError::InvalidTime);
    }
    Ok(())
}

/// Strict RFC 3339 / XML Schema `dateTime` UTC parser (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`).
/// Refuses non-UTC offsets to avoid ambiguous time-zone rewrites.
pub(crate) fn parse_rfc3339_utc(input: &str) -> Result<SystemTime, SamlVerificationError> {
    if !input.is_ascii() {
        return Err(SamlVerificationError::InvalidTime);
    }
    let bytes = input.as_bytes();
    if bytes.len() < 20 || bytes.len() > 35 || bytes[bytes.len() - 1] != b'Z' {
        return Err(SamlVerificationError::InvalidTime);
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(SamlVerificationError::InvalidTime);
    }
    let year = parse_digits(&input[0..4])? as i64;
    let month = parse_digits(&input[5..7])? as u32;
    let day = parse_digits(&input[8..10])? as u32;
    let hour = parse_digits(&input[11..13])?;
    let minute = parse_digits(&input[14..16])?;
    let second = parse_digits(&input[17..19])?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(SamlVerificationError::InvalidTime);
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(SamlVerificationError::InvalidTime);
    }

    let nanos = if bytes.len() == 20 {
        0u32
    } else if bytes[19] == b'.' {
        let frac = &input[20..bytes.len() - 1];
        if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SamlVerificationError::InvalidTime);
        }
        let mut val = parse_digits(frac)?;
        for _ in frac.len()..9 {
            val *= 10;
        }
        val as u32
    } else {
        return Err(SamlVerificationError::InvalidTime);
    };

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(SamlVerificationError::InvalidTime);
    }
    let total_secs = (days as u64)
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or(SamlVerificationError::InvalidTime)?;
    if total_secs > MAX_UNIX_SECONDS {
        return Err(SamlVerificationError::InvalidTime);
    }
    UNIX_EPOCH
        .checked_add(Duration::new(total_secs, nanos))
        .ok_or(SamlVerificationError::InvalidTime)
}

fn parse_digits(s: &str) -> Result<u64, SamlVerificationError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SamlVerificationError::InvalidTime);
    }
    s.parse::<u64>()
        .map_err(|_| SamlVerificationError::InvalidTime)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil` returning days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn decode_xml_base64(input: &str, max_decoded: usize) -> Result<Vec<u8>, SamlVerificationError> {
    let mut compact = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
            continue;
        }
        if !ch.is_ascii() {
            return Err(SamlVerificationError::InvalidClaims);
        }
        compact.push(ch);
    }
    if compact.is_empty() || compact.len() > (max_decoded / 3 + 2) * 4 {
        return Err(SamlVerificationError::InvalidClaims);
    }
    let decoded = BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| SamlVerificationError::InvalidClaims)?;
    if decoded.len() > max_decoded {
        return Err(SamlVerificationError::TooLarge);
    }
    Ok(decoded)
}

#[allow(deprecated)]
fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(left, right).is_ok()
}

// ============================================================================
// Strict Bounded Zero-XXE XML DOM & W3C Exclusive C14N
// ============================================================================

#[derive(Clone, Debug)]
struct XmlAttr {
    prefix: Option<String>,
    local_name: String,
    namespace_uri: Option<String>,
    value: String,
}

impl XmlAttr {
    fn qname(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{p}:{}", self.local_name),
            None => self.local_name.clone(),
        }
    }
}

#[derive(Clone, Debug)]
enum XmlNode {
    Element(XmlElement),
    Text(String),
}

#[derive(Clone, Debug)]
struct XmlElement {
    prefix: Option<String>,
    local_name: String,
    namespace_uri: Option<String>,
    in_scope_ns: BTreeMap<String, String>,
    attributes: Vec<XmlAttr>,
    children: Vec<XmlNode>,
}

impl XmlElement {
    fn qname(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{p}:{}", self.local_name),
            None => self.local_name.clone(),
        }
    }

    fn is_element(&self, ns: &str, local: &str) -> bool {
        self.namespace_uri.as_deref() == Some(ns) && self.local_name == local
    }

    fn attr(&self, ns: Option<&str>, local: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.namespace_uri.as_deref() == ns && a.local_name == local)
            .map(|a| a.value.as_str())
    }

    fn child_elements(&self) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(|n| match n {
            XmlNode::Element(el) => Some(el),
            XmlNode::Text(_) => None,
        })
    }

    fn child_elements_named<'a, 'b>(
        &'a self,
        ns: &'b str,
        local: &'b str,
    ) -> impl Iterator<Item = &'a XmlElement> + use<'a, 'b> {
        self.child_elements()
            .filter(move |el| el.is_element(ns, local))
    }

    /// Returns text content of a leaf element (refusing unexpected child elements).
    fn text_content(&self) -> Result<String, SamlVerificationError> {
        let mut out = String::new();
        for child in &self.children {
            match child {
                XmlNode::Text(t) => out.push_str(t),
                XmlNode::Element(_) => return Err(SamlVerificationError::InvalidStructure),
            }
        }
        Ok(out)
    }
}

fn ensure_no_non_ws_text(el: &XmlElement) -> Result<(), SamlVerificationError> {
    for child in &el.children {
        if let XmlNode::Text(text) = child {
            if !text
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            {
                return Err(SamlVerificationError::InvalidStructure);
            }
        }
    }
    Ok(())
}

fn single_child_element<'a>(
    parent: &'a XmlElement,
    ns: &str,
    local: &str,
) -> Result<&'a XmlElement, SamlVerificationError> {
    let mut iter = parent.child_elements_named(ns, local);
    let Some(first) = iter.next() else {
        return Err(SamlVerificationError::InvalidClaims);
    };
    if iter.next().is_some() {
        return Err(SamlVerificationError::InvalidStructure);
    }
    Ok(first)
}

fn count_descendants_named(el: &XmlElement, ns: &str, local: &str) -> usize {
    let mut count = usize::from(el.is_element(ns, local));
    for child in el.child_elements() {
        count += count_descendants_named(child, ns, local);
    }
    count
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
    element_count: usize,
    seen_ids: BTreeSet<String>,
}

fn parse_xml_strict(bytes: &[u8], max_bytes: usize) -> Result<XmlElement, SamlVerificationError> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(SamlVerificationError::TooLarge);
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| SamlVerificationError::MalformedXml)?;
    // Strip optional UTF-8 BOM and normalize line endings per XML 1.0 §2.11.
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let normalized = normalize_xml_line_endings(stripped)?;

    let mut parser = XmlParser {
        src: &normalized,
        pos: 0,
        element_count: 0,
        seen_ids: BTreeSet::new(),
    };

    parser.skip_ws();
    // Optional single leading XML declaration `<?xml ...?>`
    if parser.starts_with("<?xml") {
        parser.parse_xml_declaration()?;
        parser.skip_ws();
    }
    if parser.starts_with("<!") || parser.starts_with("<?") {
        return Err(SamlVerificationError::ForbiddenXmlConstruct);
    }
    if !parser.starts_with("<") {
        return Err(SamlVerificationError::MalformedXml);
    }

    let mut root_ns = BTreeMap::new();
    root_ns.insert("xml".to_owned(), XML_NS_URI.to_owned());
    let root = parser.parse_element(&root_ns, 1)?;

    parser.skip_ws();
    if parser.pos != parser.src.len() {
        if parser.starts_with("<!") || parser.starts_with("<?") {
            return Err(SamlVerificationError::ForbiddenXmlConstruct);
        }
        return Err(SamlVerificationError::MalformedXml);
    }
    Ok(root)
}

fn normalize_xml_line_endings(input: &str) -> Result<String, SamlVerificationError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\t' | '\n' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {
                return Err(SamlVerificationError::MalformedXml);
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek_byte() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_xml_declaration(&mut self) -> Result<(), SamlVerificationError> {
        // Must start with `<?xml` followed by whitespace.
        self.pos += 5;
        let ws_start = self.pos;
        self.skip_ws();
        if self.pos == ws_start {
            return Err(SamlVerificationError::ForbiddenXmlConstruct);
        }
        let end = self
            .rest()
            .find("?>")
            .ok_or(SamlVerificationError::MalformedXml)?;
        let body = &self.rest()[..end];
        if body.contains('<') || body.contains('?') {
            return Err(SamlVerificationError::ForbiddenXmlConstruct);
        }
        // Validate pseudo-attributes per XML 1.0 §2.8:
        // mandatory `version="1.0"`, optional `encoding="UTF-8"`, optional `standalone="yes"|"no"`,
        // in strict order with whitespace separation and no duplicates.
        let mut sub = XmlParser {
            src: body,
            pos: 0,
            element_count: 0,
            seen_ids: BTreeSet::new(),
        };
        let mut saw_version = false;
        let mut saw_encoding = false;
        let mut saw_standalone = false;
        let mut count = 0usize;
        loop {
            let ws_before = sub.pos;
            sub.skip_ws();
            if sub.pos == sub.src.len() {
                break;
            }
            if count > 0 && sub.pos == ws_before {
                return Err(SamlVerificationError::MalformedXml);
            }
            count += 1;
            if count > 3 {
                return Err(SamlVerificationError::MalformedXml);
            }
            let name = sub.parse_name()?;
            sub.skip_ws();
            if sub.peek_byte() != Some(b'=') {
                return Err(SamlVerificationError::MalformedXml);
            }
            sub.pos += 1;
            sub.skip_ws();
            let val = sub.parse_quoted_literal()?;
            match name {
                "version" => {
                    if saw_version || saw_encoding || saw_standalone || val != "1.0" {
                        return Err(SamlVerificationError::MalformedXml);
                    }
                    saw_version = true;
                }
                "encoding" => {
                    if !saw_version
                        || saw_encoding
                        || saw_standalone
                        || !val.eq_ignore_ascii_case("UTF-8")
                    {
                        return Err(SamlVerificationError::MalformedXml);
                    }
                    saw_encoding = true;
                }
                "standalone" => {
                    if !saw_version || saw_standalone || (val != "yes" && val != "no") {
                        return Err(SamlVerificationError::MalformedXml);
                    }
                    saw_standalone = true;
                }
                _ => return Err(SamlVerificationError::MalformedXml),
            }
        }
        if !saw_version {
            return Err(SamlVerificationError::MalformedXml);
        }
        self.pos += end + 2;
        Ok(())
    }

    fn parse_element(
        &mut self,
        parent_ns: &BTreeMap<String, String>,
        depth: usize,
    ) -> Result<XmlElement, SamlVerificationError> {
        if depth > MAX_XML_DEPTH {
            return Err(SamlVerificationError::TooLarge);
        }
        self.element_count += 1;
        if self.element_count > MAX_XML_ELEMENTS {
            return Err(SamlVerificationError::TooLarge);
        }
        if self.peek_byte() != Some(b'<') {
            return Err(SamlVerificationError::MalformedXml);
        }
        self.pos += 1;

        let raw_tag = self.parse_name()?;
        let (el_prefix, el_local) = split_qname(raw_tag)?;
        if el_prefix == Some("xmlns") {
            return Err(SamlVerificationError::MalformedXml);
        }

        let mut raw_attrs: Vec<(&'a str, String)> = Vec::new();
        let mut raw_attr_names = BTreeSet::new();
        let mut self_closing = false;

        loop {
            let ws_before = self.pos;
            self.skip_ws();
            if self.starts_with("/>") {
                self.pos += 2;
                self_closing = true;
                break;
            }
            if self.peek_byte() == Some(b'>') {
                self.pos += 1;
                break;
            }
            if self.pos == ws_before {
                return Err(SamlVerificationError::MalformedXml);
            }
            if raw_attrs.len() >= MAX_XML_ATTRIBUTES {
                return Err(SamlVerificationError::TooLarge);
            }
            let attr_name = self.parse_name()?;
            if !raw_attr_names.insert(attr_name) {
                return Err(SamlVerificationError::MalformedXml);
            }
            self.skip_ws();
            if self.peek_byte() != Some(b'=') {
                return Err(SamlVerificationError::MalformedXml);
            }
            self.pos += 1;
            self.skip_ws();
            let attr_val = self.parse_attr_value()?;
            raw_attrs.push((attr_name, attr_val));
        }

        // First pass over attributes: resolve namespace declarations (`xmlns` / `xmlns:p`).
        let mut in_scope_ns = parent_ns.clone();
        for (name, val) in &raw_attrs {
            if *name == "xmlns" {
                if val == XML_NS_URI || val == XMLNS_NS_URI {
                    return Err(SamlVerificationError::MalformedXml);
                }
                if val.is_empty() {
                    in_scope_ns.remove("");
                } else {
                    in_scope_ns.insert(String::new(), val.clone());
                }
            } else if let Some(prefix) = name.strip_prefix("xmlns:") {
                if prefix.is_empty()
                    || prefix == "xmlns"
                    || !is_valid_ncname(prefix)
                    || val.is_empty()
                    || val == XMLNS_NS_URI
                    || (prefix == "xml" && val != XML_NS_URI)
                    || (prefix != "xml" && val == XML_NS_URI)
                {
                    return Err(SamlVerificationError::MalformedXml);
                }
                in_scope_ns.insert(prefix.to_owned(), val.clone());
            }
        }

        // Resolve element namespace.
        let el_ns = match el_prefix {
            Some(p) => Some(
                in_scope_ns
                    .get(p)
                    .cloned()
                    .ok_or(SamlVerificationError::MalformedXml)?,
            ),
            None => in_scope_ns.get("").filter(|u| !u.is_empty()).cloned(),
        };

        // Second pass over regular attributes: resolve namespaces, reject expanded duplicates,
        // and enforce document-wide ID uniqueness.
        let mut attributes = Vec::new();
        let mut expanded_attr_keys: BTreeSet<(Option<String>, String)> = BTreeSet::new();
        for (name, val) in raw_attrs {
            if name == "xmlns" || name.starts_with("xmlns:") {
                continue;
            }
            let (attr_prefix, attr_local) = split_qname(name)?;
            let attr_ns = match attr_prefix {
                Some(p) => Some(
                    in_scope_ns
                        .get(p)
                        .cloned()
                        .ok_or(SamlVerificationError::MalformedXml)?,
                ),
                None => None, // Default namespace never applies to unprefixed attributes.
            };
            if !expanded_attr_keys.insert((attr_ns.clone(), attr_local.to_owned())) {
                return Err(SamlVerificationError::MalformedXml);
            }
            // Enforce global unique IDs across `ID`, `Id`, `id`, and `xml:id`.
            let is_id_attr = matches!(attr_local, "ID" | "Id" | "id")
                && (attr_ns.is_none() || attr_ns.as_deref() == Some(XML_NS_URI));
            if is_id_attr {
                if val.is_empty()
                    || val.len() > MAX_SAML_ASSERTION_ID_BYTES
                    || !is_valid_ncname(&val)
                {
                    return Err(SamlVerificationError::InvalidClaims);
                }
                if !self.seen_ids.insert(val.clone()) {
                    return Err(SamlVerificationError::DuplicateId);
                }
            }
            attributes.push(XmlAttr {
                prefix: attr_prefix.map(str::to_owned),
                local_name: attr_local.to_owned(),
                namespace_uri: attr_ns,
                value: val,
            });
        }

        let mut children = Vec::new();
        if !self_closing {
            loop {
                if self.pos >= self.src.len() {
                    return Err(SamlVerificationError::MalformedXml);
                }
                if self.starts_with("</") {
                    self.pos += 2;
                    let close_tag = self.parse_name()?;
                    self.skip_ws();
                    if self.peek_byte() != Some(b'>') || close_tag != raw_tag {
                        return Err(SamlVerificationError::MalformedXml);
                    }
                    self.pos += 1;
                    break;
                }
                if self.starts_with("<!") || self.starts_with("<?") {
                    return Err(SamlVerificationError::ForbiddenXmlConstruct);
                }
                if self.peek_byte() == Some(b'<') {
                    let child = self.parse_element(&in_scope_ns, depth + 1)?;
                    children.push(XmlNode::Element(child));
                } else {
                    let text = self.parse_text()?;
                    if !text.is_empty() {
                        children.push(XmlNode::Text(text));
                    }
                }
            }
        }

        Ok(XmlElement {
            prefix: el_prefix.map(str::to_owned),
            local_name: el_local.to_owned(),
            namespace_uri: el_ns,
            in_scope_ns,
            attributes,
            children,
        })
    }

    fn parse_name(&mut self) -> Result<&'a str, SamlVerificationError> {
        let start = self.pos;
        let mut chars = self.rest().char_indices();
        let Some((_, first)) = chars.next() else {
            return Err(SamlVerificationError::MalformedXml);
        };
        if !is_xml_name_start_char(first) {
            return Err(SamlVerificationError::MalformedXml);
        }
        let mut end = first.len_utf8();
        for (idx, ch) in chars {
            if is_xml_name_char(ch) {
                end = idx + ch.len_utf8();
            } else {
                break;
            }
        }
        self.pos = start + end;
        Ok(&self.src[start..self.pos])
    }

    fn parse_quoted_literal(&mut self) -> Result<&'a str, SamlVerificationError> {
        let quote = self
            .peek_byte()
            .ok_or(SamlVerificationError::MalformedXml)?;
        if quote != b'"' && quote != b'\'' {
            return Err(SamlVerificationError::MalformedXml);
        }
        self.pos += 1;
        let start = self.pos;
        let Some(offset) = self.rest().find(char::from(quote)) else {
            return Err(SamlVerificationError::MalformedXml);
        };
        self.pos = start + offset + 1;
        Ok(&self.src[start..start + offset])
    }

    fn parse_attr_value(&mut self) -> Result<String, SamlVerificationError> {
        let quote = self
            .peek_byte()
            .ok_or(SamlVerificationError::MalformedXml)?;
        if quote != b'"' && quote != b'\'' {
            return Err(SamlVerificationError::MalformedXml);
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b == quote {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'<' {
                return Err(SamlVerificationError::MalformedXml);
            }
            if b == b'&' {
                let decoded = self.parse_entity_ref()?;
                out.push(decoded);
            } else if matches!(b, b'\t' | b'\n' | b'\r') {
                // XML 1.0 §3.3.3 attribute-value whitespace normalization.
                out.push(' ');
                self.pos += 1;
            } else {
                let ch = self
                    .rest()
                    .chars()
                    .next()
                    .ok_or(SamlVerificationError::MalformedXml)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
            if out.len() > MAX_XML_TEXT_BYTES {
                return Err(SamlVerificationError::TooLarge);
            }
        }
        Err(SamlVerificationError::MalformedXml)
    }

    fn parse_text(&mut self) -> Result<String, SamlVerificationError> {
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b == b'<' {
                break;
            }
            if b == b'&' {
                let decoded = self.parse_entity_ref()?;
                out.push(decoded);
            } else {
                // XML 1.0 §2.4 forbids literal `]]>` in character data.
                if b == b']' && self.starts_with("]]>") {
                    return Err(SamlVerificationError::MalformedXml);
                }
                let ch = self
                    .rest()
                    .chars()
                    .next()
                    .ok_or(SamlVerificationError::MalformedXml)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
            if out.len() > MAX_XML_TEXT_BYTES {
                return Err(SamlVerificationError::TooLarge);
            }
        }
        Ok(out)
    }

    fn parse_entity_ref(&mut self) -> Result<char, SamlVerificationError> {
        // Consumes `&...;`. Only the 5 predefined XML 1.0 entities and valid numeric
        // character references are admitted. Any custom entity (e.g. `&xxe;`) is refused.
        self.pos += 1; // skip '&'
        let Some(semi) = self.rest().find(';') else {
            return Err(SamlVerificationError::MalformedXml);
        };
        if semi == 0 || semi > 16 {
            return Err(SamlVerificationError::ForbiddenXmlConstruct);
        }
        let name = &self.rest()[..semi];
        self.pos += semi + 1;
        match name {
            "amp" => Ok('&'),
            "lt" => Ok('<'),
            "gt" => Ok('>'),
            "quot" => Ok('"'),
            "apos" => Ok('\''),
            _ if name.starts_with("#x") => {
                let digits = &name[2..];
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(SamlVerificationError::MalformedXml);
                }
                let code = u32::from_str_radix(digits, 16)
                    .map_err(|_| SamlVerificationError::MalformedXml)?;
                decode_xml_char_code(code)
            }
            _ if name.starts_with('#') => {
                let digits = &name[1..];
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(SamlVerificationError::MalformedXml);
                }
                let code = digits
                    .parse::<u32>()
                    .map_err(|_| SamlVerificationError::MalformedXml)?;
                decode_xml_char_code(code)
            }
            _ => Err(SamlVerificationError::ForbiddenXmlConstruct),
        }
    }
}

fn decode_xml_char_code(code: u32) -> Result<char, SamlVerificationError> {
    let valid = code == 0x9
        || code == 0xA
        || code == 0xD
        || (0x20..=0xD7FF).contains(&code)
        || (0xE000..=0xFFFD).contains(&code)
        || (0x10000..=0x10FFFF).contains(&code);
    if !valid {
        return Err(SamlVerificationError::MalformedXml);
    }
    char::from_u32(code).ok_or(SamlVerificationError::MalformedXml)
}

fn split_qname(name: &str) -> Result<(Option<&str>, &str), SamlVerificationError> {
    match name.split_once(':') {
        None => {
            if is_valid_ncname(name) {
                Ok((None, name))
            } else {
                Err(SamlVerificationError::MalformedXml)
            }
        }
        Some((prefix, local)) => {
            if is_valid_ncname(prefix) && is_valid_ncname(local) {
                Ok((Some(prefix), local))
            } else {
                Err(SamlVerificationError::MalformedXml)
            }
        }
    }
}

fn is_valid_ncname(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first == ':' || !is_xml_name_start_char(first) {
        return false;
    }
    chars.all(|c| c != ':' && is_xml_name_char(c))
}

fn is_xml_name_start_char(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || ch == '_'
        || ch == ':'
        || matches!(ch as u32,
            0xC0..=0xD6
            | 0xD8..=0xF6
            | 0xF8..=0x2FF
            | 0x370..=0x37D
            | 0x37F..=0x1FFF
            | 0x200C..=0x200D
            | 0x2070..=0x218F
            | 0x2C00..=0x2FEF
            | 0x3001..=0xD7FF
            | 0xF900..=0xFDCF
            | 0xFDF0..=0xFFFD
            | 0x10000..=0xEFFFF
        )
}

fn is_xml_name_char(ch: char) -> bool {
    is_xml_name_start_char(ch)
        || ch.is_ascii_digit()
        || matches!(ch, '-' | '.' | '\u{B7}')
        || matches!(ch as u32, 0x0300..=0x036F | 0x203F..=0x2040)
}

/// W3C Exclusive XML Canonicalization 1.0 (`http://www.w3.org/2001/10/xml-exc-c14n#`).
fn canonicalize_exc_c14n(
    element: &XmlElement,
    inclusive_prefixes: &BTreeSet<String>,
    skip_child_index: Option<usize>,
) -> Result<Vec<u8>, SamlVerificationError> {
    let mut out = String::new();
    let rendered_ns = BTreeMap::new();
    write_exc_c14n_element(
        element,
        inclusive_prefixes,
        skip_child_index,
        &rendered_ns,
        &mut out,
    )?;
    Ok(out.into_bytes())
}

fn write_exc_c14n_element(
    element: &XmlElement,
    inclusive_prefixes: &BTreeSet<String>,
    skip_child_index: Option<usize>,
    rendered_ns: &BTreeMap<String, String>,
    out: &mut String,
) -> Result<(), SamlVerificationError> {
    if out.len() > MAX_C14N_OUTPUT_BYTES {
        return Err(SamlVerificationError::TooLarge);
    }

    // 1. Collect visibly utilized prefixes + inclusive prefixes bound in scope.
    let mut utilized: BTreeSet<String> = BTreeSet::new();
    utilized.insert(element.prefix.as_deref().unwrap_or("").to_owned());
    for attr in &element.attributes {
        if let Some(p) = &attr.prefix {
            utilized.insert(p.clone());
        }
    }
    for inc in inclusive_prefixes {
        if element.in_scope_ns.contains_key(inc) || (inc.is_empty() && rendered_ns.contains_key(""))
        {
            utilized.insert(inc.clone());
        }
    }

    // 2. Decide which namespace declarations must be rendered on this element.
    let mut next_rendered = rendered_ns.clone();
    let mut ns_to_emit: Vec<(&str, &str)> = Vec::new();
    for prefix in &utilized {
        if prefix == "xml" {
            continue;
        }
        let current_uri = element
            .in_scope_ns
            .get(prefix)
            .map(String::as_str)
            .unwrap_or("");
        let prior_uri = rendered_ns.get(prefix).map(String::as_str).unwrap_or("");
        if current_uri != prior_uri {
            ns_to_emit.push((prefix.as_str(), current_uri));
            if current_uri.is_empty() {
                next_rendered.remove(prefix);
            } else {
                next_rendered.insert(prefix.clone(), current_uri.to_owned());
            }
        }
    }

    // 3. Emit start tag: `<qname`, sorted xmlns decls, sorted regular attrs, `>`.
    let qname = element.qname();
    out.push('<');
    out.push_str(&qname);

    for (prefix, uri) in ns_to_emit {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(prefix);
            out.push_str("=\"");
        }
        write_c14n_attr_value(uri, out);
        out.push('"');
    }

    let mut sorted_attrs: Vec<&XmlAttr> = element.attributes.iter().collect();
    sorted_attrs.sort_by(|a, b| {
        let a_ns = a.namespace_uri.as_deref().unwrap_or("");
        let b_ns = b.namespace_uri.as_deref().unwrap_or("");
        a_ns.cmp(b_ns).then_with(|| a.local_name.cmp(&b.local_name))
    });
    for attr in sorted_attrs {
        out.push(' ');
        out.push_str(&attr.qname());
        out.push_str("=\"");
        write_c14n_attr_value(&attr.value, out);
        out.push('"');
    }
    out.push('>');

    // 4. Emit children (skipping excised `<ds:Signature>` at root if requested).
    for (idx, child) in element.children.iter().enumerate() {
        if skip_child_index == Some(idx) {
            continue;
        }
        match child {
            XmlNode::Text(t) => write_c14n_text(t, out),
            XmlNode::Element(child_el) => {
                write_exc_c14n_element(child_el, inclusive_prefixes, None, &next_rendered, out)?;
            }
        }
        if out.len() > MAX_C14N_OUTPUT_BYTES {
            return Err(SamlVerificationError::TooLarge);
        }
    }

    // 5. Always emit explicit closing tag (never self-closing in C14N).
    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
    Ok(())
}

fn write_c14n_text(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

fn write_c14n_attr_value(val: &str, out: &mut String) {
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

/// Real test-only RSA-2048 SAML 2.0 XML-DSig signer & fixture helpers.
#[cfg(test)]
pub(crate) mod test_support {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};

    use super::*;

    // Public test-only RSA-2048 PKCS#8 keypair (same fixture family as oauth.rs tests).
    pub(super) const TEST_PRIVATE_KEY_PKCS8: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3wxLvB3SX9fKLLBY8rXXENHK3d78DfxpG7Uq1q9RbtvOHs2m/iU4p0xqHeD35ZG4FGXdzhQWtfp4ydwdqd098z5JHMWyR5naVmF37sykkkNSyBKA6eRYfurtlep9GVlrjpTbqEvo6777nSL9Ozq6hUzU4fPdmk8U1yZ/prSbiDbUcH8HgrgoOHfBM0vg9bM8EVtpKJtwjc1sAfG96k2TEB5tRSCaolhkpMpXdHF6zCZukHvK1DrLVpUvYlgrPfIfucb/8Ws4WxNMOg7M36actazuged0lVpNpbRNHIg+Wss+wUsRKgXhDCAlmWivcyhoLM+Jj5dnWZpeqNE4J6cXBAgMBAAECgf9ofHL3lrWk8iPHHnpGZhrgRTI1P9FMm6jFS4d/ZQSKYax3LHyke94FyhL7lFMoywIDxEc3WBuyWpx49VUyJET+Ish50pB5JSGoTcqio2xxbiiCUD8LAG6j+/kx6ldGFzP23Koszj2Z5VgXCjY9CSgicr2AMQ47NSqdOtfCdsH1Jf4A2D8U6sLFR1FDKZVie5SiZC41/91897QyySDdxEO2bbxb4ZA47EBF+dfQyEXtXDJ34oBrncVepELv9B5hWu+Z4Uf5DK78Ww8NiU1U+bLVIL5yreK/UaHgVgEJQepTKAzTr4OMT0ZXTAZT5OfoMKmWbq6iQ5mukU8rLUg1xLECgYEA8g2q98V+XvyZQ5kFI/Skj6bxwbRw+mr0SbrWoCSP0VOV4gQ5ED7VnPwGFW8GPR3nqA4Rdx9qul7kttHQnEpbYgk4A2NTRzgqWeu0dfOS2+u+UB44SstamiZfxbNKzLHayJzPMZSZMq2fJhNs8FQtGa3ES3qRJavSOtB34meI4HECgYEAwlmY9AEthueuEaU4ZDHNeYaNwv+TO8QAixl6lj2vztTmVAAFOL7aXNWb+WCQ3SyyDkSty/Kk19e+e5s496keZLxUbyTsboP2LTu0H+45gIUkDAVp/ACXK5dOJT4Vj3jjPUuY9R3CxXvIUEDuzN2hmxTVOq7y53u71sYx5mRn4lECgYEAmNq8vp7/AKjveFqnfl89lGHOhY6XUew8vFq6soKkN4JbQlF8X5/ucaZNiTeFbw71fZD0wo8abPsD39d7r1bdgnlj3+/XZUA4rnREj7/zW+HxWtLapZDpdDMLg+OHNuCR0uIDjcHTRMeTmw3lW5csq+yp6yhJhMqOhgmjy1uqemECgYEAtNeWQYZPDLbL/FNW87R709bmVkpmgDhToRtmPCLOUpE8eXFDapf8rGF/rz6xzXxnemthpOL1jHqOHopDKgBN7cJodrtO3U8hZNmnNAcBrps0/ZKUGg+ams9BwdnRSh1cpY6Ql5THxeb2b+bbzfl1BM8P0nk0QT2bfbASgqVvHOECgYEA2D+89N+YGmI052k8Ow/QBjB/IBhO90syi3TvinbK4B2Y1wQDqt7f50lPvWzoUYFH0cq8RlroCou71gkiBxFnd7BFHVDFuyA24o7sPctQ322KMty/eSHXwQugJRRylNBXFvJXrIhfdiV+OvZ9NVXTESeVT0x5eGAI+1QTdjZCKiQ=";
    const TEST_MODULUS_B64URL: &str = "t8MS7wd0l_XyiywWPK11xDRyt3e_A38aRu1KtavUW7bzh7Npv4lOKdMah3g9-WRuBRl3c4UFrX6eMncHandPfM-SRzFskeZ2lZhd-7MpJJDUsgSgOnkWH7q7ZXqfRlZa46U26hL6Ou--50i_Ts6uoVM1OHz3ZpPFNcmf6a0m4g21HB_B4K4KDh3wTNL4PWzPBFbaSibcI3NbAHxvepNkxAebUUgmqJYZKTKV3RxeswmbpB7ytQ6y1aVL2JYKz3yH7nG__FrOFsTTDoOzN-mnLWs7oHndJVaTaW0TRyIPlrLPsFLESoF4QwgJZlor3MoaCzPiY-XZ1maXqjROCenFwQ";

    const OTHER_PRIVATE_KEY_PKCS8: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCY2wvRBbfWvU+0NMSMlm+FPpoUnUgNPvq0bNVdGsOuQ9VUEAdwttd0Ieca2xjKpNoe/Qd7l1IRth2X6aEQWaXVvlKfjz0UWbJ0LVUJwit+rHSxq0Oxb/0fRtAJKudeLZ1n0ME8t62oFDuSIl8Vkg1sSQoIUXwhfZ7lCu+4YU8rcH83d4PxBMu9BwDPQN1tuaD7rYuxRsqXBM9zbsKseZpVCs1K3b2TbkqZTU/JrbnVZuGuni1z95g368kIzuPtvSn/bLkQnY0qQYadjb3dV7BXj+IDZtKaIVvrqwN9aU4PGKk8O7gtlbA6JkttgCgIQxy8EH+jnxFGWXJRRHL35wDvAgMBAAECggEAFQ7dpTbedCJciqetCZk9VTlMoi5mMLz5GPDYFsg10RozQi4lzZdtkz2LHci1X6WFDzkuALmAwEPl9nm54LYZAfCtvUxPI9s/mdXCSLfhT3A+xgNMLh5kMXI1/YKq9pneJ4vmMzvdcVxoNeJaVcRrPlHJpLUPyXq0ReWoei7zEzlpKyy+iJe3HKYlRVuEw73np6SLKXiEs4XoyXpqtRhhkoGv3TcBmZBFtdQKIPwC3Xpj3YxtXBmMlC6/rCI/pZh88W2I/u01GMfRySvcj1RCScjme7i/Jx72uWyaEfACgNiv9wps+EoYliZP86IrQcLECRIxEta8vtSYMZV6wTQjsQKBgQDIFDvBPWjvYG3NVb157CGkn6UftDbHaShr6j/+HLJ66/EK57tvzxwEAOm1JC1mW0A5mLkIO94jywjcj8WLlaeZmwZjRdeuu6cKNkFjGLsZvpzf2NSaKBhh/LGVN2Lrqr4H7lb8HW0BgARkOUYNF6647lSi0t/NjFlHw3OCsh58SwKBgQDDk/P55cUKE7/XL8Ul3c0en8ZVeZWEh45ZdYvgpWP/IyTE5QcnvL64+RVxQhtLjW8cTSiQjY1KX9Mk31v+gPK62aPVKiaEm0N6uxqqtjjsxhyucn/D+G4qyT6hEZ/ONTvG1X2jgc9SwhpR/Lmd6z+ZDq1hAs6Wa2JHwPBANj0fbQKBgQCgt8AYReAZCXiqTIlbeta7ipH1mam3HT2fEhg9Y4frPcPuYp8p/VAf1yvkmh7t7bb1jTx05MJYNiv0IHkq2xg6R1EmRWAvuAVCKrrzg1YoI/mXxnFhM3wCmh18I3WOoSTs8gNlma2KWu8sIuWmdrOfUbMi6Alm76p3/wS2o6XhaQKBgHneBofwAdCer8qhrKJEzFzJyGdYhK95XF0oHsoTpPTFbFL4N3YuaVWPeCoDvEhe0B59gcpZOfJfNY1jVMqIhTejCDB6vFei+/BNCHfZZi074YFePXjao6MrlUf+WGrAxwfF3iz1ZT+3TXlLFkpt3Uo9WBH8EsiuDyaQ9eO9KGcdAoGAHBD48RH14kGmEgdrn8nNJ/U+E13OGaFNCBmMSJJ5/bKn9Kd0rvMMtQZOKKoMQlave6AFKgoDLpfGr6HcjZ3JDcB7CsKTn435ZCs+aBUKSqh+uTTm1YmVDHEyGovtLWZwg8NaGTBKgLrwzJt9kG5Eaje7bManLoIXPmxDYiCfnlE=";

    pub fn test_jwks() -> Vec<u8> {
        format!(
            r#"{{"keys":[{{"kty":"RSA","alg":"RS256","use":"sig","kid":"saml-idp-key-1","n":"{TEST_MODULUS_B64URL}","e":"AQAB"}}]}}"#
        )
        .into_bytes()
    }

    pub fn test_rsa_key_spec(cert_pin: Option<Sha256Digest>) -> SamlRsaKeySpec {
        SamlRsaKeySpec {
            key_id: "saml-idp-key-1".to_owned(),
            modulus: URL_SAFE_NO_PAD.decode(TEST_MODULUS_B64URL).unwrap(),
            exponent: ADMITTED_RSA_PUBLIC_EXPONENT.to_vec(),
            cert_sha256: cert_pin,
        }
    }

    pub fn sign_assertion(
        assertion_id: &str,
        issuer: &str,
        subject: &str,
        audience: &str,
        recipient: &str,
        in_response_to: Option<&str>,
        tenant: Option<&str>,
        issue_instant: &str,
        not_before: &str,
        not_on_or_after: &str,
        authn_instant: &str,
        use_other_key: bool,
        sig_alg: &str,
        digest_alg: &str,
        include_key_name: Option<&str>,
        cert_der: Option<&[u8]>,
    ) -> String {
        let irt_attr = in_response_to
            .map(|v| format!(r#" InResponseTo="{v}""#))
            .unwrap_or_default();
        let tenant_block = tenant
            .map(|t| {
                format!(
                    r#"<saml:AttributeStatement><saml:Attribute Name="tenant"><saml:AttributeValue>{t}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#
                )
            })
            .unwrap_or_default();

        let unsigned_assertion = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" IssueInstant="{issue}" Version="2.0">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject>"#,
                r#"<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{subject}</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData NotOnOrAfter="{not_after}" Recipient="{recipient}"{irt}/>"#,
                r#"</saml:SubjectConfirmation>"#,
                r#"</saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}" SessionIndex="sess-42">"#,
                r#"<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>"#,
                r#"</saml:AuthnStatement>"#,
                r#"{tenant_block}"#,
                r#"</saml:Assertion>"#
            ),
            id = assertion_id,
            issue = issue_instant,
            issuer = issuer,
            subject = subject,
            not_after = not_on_or_after,
            recipient = recipient,
            irt = irt_attr,
            not_before = not_before,
            audience = audience,
            authn = authn_instant,
            tenant_block = tenant_block,
        );

        let parsed =
            parse_xml_strict(unsigned_assertion.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
        let c14n_assertion = canonicalize_exc_c14n(&parsed, &BTreeSet::new(), None).unwrap();
        let digest = sha256_bounded(&c14n_assertion, MAX_C14N_OUTPUT_BYTES).unwrap();
        let digest_b64 = BASE64_STANDARD.encode(digest.as_bytes());

        let signed_info_xml = format!(
            concat!(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<ds:SignatureMethod Algorithm="{sig_alg}"/>"#,
                r##"<ds:Reference URI="#{id}">"##,
                r#"<ds:Transforms>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="{digest_alg}"/>"#,
                r#"<ds:DigestValue>{digest_b64}</ds:DigestValue>"#,
                r#"</ds:Reference>"#,
                r#"</ds:SignedInfo>"#
            ),
            sig_alg = sig_alg,
            id = assertion_id,
            digest_alg = digest_alg,
            digest_b64 = digest_b64,
        );
        let parsed_si =
            parse_xml_strict(signed_info_xml.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
        let c14n_si = canonicalize_exc_c14n(&parsed_si, &BTreeSet::new(), None).unwrap();

        let pkcs8_b64 = if use_other_key {
            OTHER_PRIVATE_KEY_PKCS8
        } else {
            TEST_PRIVATE_KEY_PKCS8
        };
        let key_pair = RsaKeyPair::from_pkcs8(&BASE64_STANDARD.decode(pkcs8_b64).unwrap()).unwrap();
        let mut sig = vec![0u8; key_pair.public().modulus_len()];
        key_pair
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), &c14n_si, &mut sig)
            .unwrap();
        let sig_b64 = BASE64_STANDARD.encode(&sig);

        let key_info_xml = match (include_key_name, cert_der) {
            (None, None) => String::new(),
            (kn, cert) => {
                let mut inner = String::new();
                if let Some(name) = kn {
                    inner.push_str(&format!("<ds:KeyName>{name}</ds:KeyName>"));
                }
                if let Some(der) = cert {
                    let b64 = BASE64_STANDARD.encode(der);
                    inner.push_str(&format!(
                        "<ds:X509Data><ds:X509Certificate>{b64}</ds:X509Certificate></ds:X509Data>"
                    ));
                }
                format!("<ds:KeyInfo>{inner}</ds:KeyInfo>")
            }
        };

        let signature_block = format!(
            concat!(
                r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"{signed_info}"#,
                r#"<ds:SignatureValue>{sig_b64}</ds:SignatureValue>"#,
                r#"{key_info}"#,
                r#"</ds:Signature>"#
            ),
            signed_info = signed_info_xml,
            sig_b64 = sig_b64,
            key_info = key_info_xml,
        );

        let insert_at = unsigned_assertion
            .find("</saml:Issuer>")
            .expect("issuer closing tag")
            + "</saml:Issuer>".len();
        let mut signed_assertion =
            String::with_capacity(unsigned_assertion.len() + signature_block.len());
        signed_assertion.push_str(&unsigned_assertion[..insert_at]);
        signed_assertion.push_str(&signature_block);
        signed_assertion.push_str(&unsigned_assertion[insert_at..]);
        signed_assertion
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    const ISSUER: &str = "https://idp.enterprise.example";
    const AUDIENCE: &str = "https://as.enterprise.example";
    const RECIPIENT: &str = "https://client.enterprise.example/saml/acs";
    const ISSUE: &str = "2026-12-03T01:00:00Z";
    const NOT_BEFORE: &str = "2026-12-03T00:59:30Z";
    const NOT_AFTER: &str = "2026-12-03T01:05:00Z";
    const AUTHN: &str = "2026-12-03T00:59:55Z";

    fn now() -> SystemTime {
        parse_rfc3339_utc("2026-12-03T01:01:00Z").unwrap()
    }

    fn keys() -> SamlVerificationKeys {
        SamlVerificationKeys::from_trusted_jwks(ISSUER, 3, &test_jwks()).unwrap()
    }

    fn base_expectations() -> SamlAssertionExpectations<'static> {
        SamlAssertionExpectations {
            audience: AUDIENCE,
            recipient: RECIPIENT,
            in_response_to: Some("_req_12345"),
            tenant: TenantExpectation::SingleTenant,
            tenant_attribute_name: None,
            max_authentication_age: Some(Duration::from_secs(300)),
            time: JwtTimePolicy::oidc_default(),
        }
    }

    fn valid_signed_assertion() -> String {
        sign_assertion(
            "_assert_1",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            None,
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            false,
            ALG_RSA_SHA256,
            ALG_SHA256,
            Some("saml-idp-key-1"),
            None,
        )
    }

    #[test]
    fn valid_signed_assertion_and_response_envelope_verify_cryptographically() {
        let xml = valid_signed_assertion();
        let verified = verify_saml_assertion(xml.as_bytes(), &keys(), &base_expectations(), now())
            .expect("valid signed assertion must verify");

        assert_eq!(verified.issuer(), ISSUER);
        assert_eq!(verified.assertion_id(), "_assert_1");
        assert_eq!(verified.subject().as_str(), "alice-saml-sub");
        assert_eq!(
            verified.name_id_format(),
            Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
        );
        assert_eq!(verified.audience(), AUDIENCE);
        assert_eq!(verified.recipient(), RECIPIENT);
        assert_eq!(verified.in_response_to(), Some("_req_12345"));
        assert!(verified.tenant().is_none());
        assert_eq!(verified.session_index(), Some("sess-42"));
        assert_eq!(verified.key_id(), "saml-idp-key-1");
        assert_eq!(verified.key_generation(), 3);

        // Wrap the exact signed assertion inside a <samlp:Response> envelope.
        let response_xml = format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_1" InResponseTo="_req_12345" IssueInstant="{issue}" Destination="{recipient}" Version="2.0">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                r#"{assertion}"#,
                r#"</samlp:Response>"#
            ),
            issue = ISSUE,
            recipient = RECIPIENT,
            issuer = ISSUER,
            assertion = xml,
        );
        let wrapped = verify_saml_assertion(
            response_xml.as_bytes(),
            &keys(),
            &base_expectations(),
            now(),
        )
        .expect("valid wrapped SAML Response must verify");
        assert_eq!(wrapped.assertion_digest(), verified.assertion_digest());
        assert_eq!(wrapped.subject().as_str(), "alice-saml-sub");
    }

    #[test]
    fn cert_pin_verification_accepts_pinned_cert_and_rejects_mismatched_cert() {
        let cert_der = b"DER-ENCODED-TEST-IDP-CERT-V1";
        let cert_pin = sha256_bounded(cert_der, MAX_SAML_CERT_DER_BYTES).unwrap();
        let pinned_keys = SamlVerificationKeys::from_rsa_components(
            ISSUER,
            5,
            &[test_rsa_key_spec(Some(cert_pin))],
        )
        .unwrap();

        let good_xml = sign_assertion(
            "_assert_pin_ok",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            None,
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            false,
            ALG_RSA_SHA256,
            ALG_SHA256,
            None, // key resolved via pinned cert match without KeyName
            Some(cert_der),
        );
        let verified = verify_saml_assertion(
            good_xml.as_bytes(),
            &pinned_keys,
            &base_expectations(),
            now(),
        )
        .expect("matching pinned cert must verify");
        assert_eq!(verified.key_generation(), 5);

        // Planted negative: different wire certificate with same RSA key must fail KeyMismatch.
        let wrong_cert_xml = sign_assertion(
            "_assert_pin_bad",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            None,
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            false,
            ALG_RSA_SHA256,
            ALG_SHA256,
            None,
            Some(b"DIFFERENT-ATTACKER-CERT"),
        );
        assert_eq!(
            verify_saml_assertion(
                wrong_cert_xml.as_bytes(),
                &pinned_keys,
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::KeyMismatch
        );
    }

    #[test]
    fn rejects_xxe_doctype_entity_comments_and_cdata() {
        let valid = valid_signed_assertion();

        // Planted negative: DOCTYPE / external ENTITY (XXE)
        let xxe = format!(r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>{valid}"#);
        assert_eq!(
            verify_saml_assertion(xxe.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::ForbiddenXmlConstruct
        );

        // Planted negative: XML comment injection (comment-splitting attack)
        let commented = valid.replacen("alice-saml-sub", "alice<!--split-->-saml-sub", 1);
        assert_eq!(
            verify_saml_assertion(commented.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::ForbiddenXmlConstruct
        );

        // Planted negative: CDATA section
        let cdata = valid.replacen("alice-saml-sub", "<![CDATA[alice-saml-sub]]>", 1);
        assert_eq!(
            verify_saml_assertion(cdata.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::ForbiddenXmlConstruct
        );

        // Planted negative: custom entity reference
        let custom_entity = valid.replacen("alice-saml-sub", "&custom;", 1);
        assert_eq!(
            verify_saml_assertion(
                custom_entity.as_bytes(),
                &keys(),
                &base_expectations(),
                now()
            )
            .unwrap_err(),
            SamlVerificationError::ForbiddenXmlConstruct
        );
    }

    #[test]
    fn rejects_xsw_duplicate_assertions_ds_object_and_duplicate_ids() {
        let valid = valid_signed_assertion();

        // XSW-1 / XSW-2: Second unsigned Assertion as sibling inside <samlp:Response>
        let evil_unsigned = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil_2" IssueInstant="2026-12-03T01:00:00Z" Version="2.0"><saml:Issuer>https://idp.enterprise.example</saml:Issuer><saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject></saml:Assertion>"#;
        let xsw_sibling = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_xsw" InResponseTo="_req_12345" IssueInstant="{ISSUE}" Destination="{RECIPIENT}" Version="2.0"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{evil_unsigned}{valid}</samlp:Response>"#
        );
        assert_eq!(
            verify_saml_assertion(xsw_sibling.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::InvalidStructure
        );

        // XSW-7/8: <ds:Object> smuggled into <ds:Signature>
        let with_object = valid.replacen(
            "</ds:Signature>",
            "<ds:Object><evil/></ds:Object></ds:Signature>",
            1,
        );
        assert_eq!(
            verify_saml_assertion(with_object.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::InvalidStructure
        );

        // Duplicate ID anywhere in the document
        let dup_id_resp = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_assert_1" InResponseTo="_req_12345" IssueInstant="{ISSUE}" Destination="{RECIPIENT}" Version="2.0"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{valid}</samlp:Response>"#
        );
        assert_eq!(
            verify_saml_assertion(dup_id_resp.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::DuplicateId
        );
    }

    #[test]
    fn rejects_tampered_subject_bad_signature_and_weak_algorithms() {
        let valid = valid_signed_assertion();

        // Tamper one character in NameID after signing -> digest mismatch!
        let tampered = valid.replacen("alice-saml-sub", "admin-saml-sub", 1);
        assert_eq!(
            verify_saml_assertion(tampered.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::InvalidDigest
        );

        // Signed with an untrusted RSA key -> InvalidSignature!
        let wrong_key = sign_assertion(
            "_assert_wrong_key",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            None,
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            true,
            ALG_RSA_SHA256,
            ALG_SHA256,
            Some("saml-idp-key-1"),
            None,
        );
        assert_eq!(
            verify_saml_assertion(wrong_key.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::InvalidSignature
        );

        // Downgraded rsa-sha1 SignatureMethod -> UnsupportedAlgorithm!
        let sha1_sig = sign_assertion(
            "_assert_sha1_sig",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            None,
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            false,
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            ALG_SHA256,
            Some("saml-idp-key-1"),
            None,
        );
        assert_eq!(
            verify_saml_assertion(sha1_sig.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::UnsupportedAlgorithm
        );

        // Downgraded sha1 DigestMethod -> UnsupportedAlgorithm!
        let sha1_dig = sign_assertion(
            "_assert_sha1_dig",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            None,
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            false,
            ALG_RSA_SHA256,
            "http://www.w3.org/2000/09/xmldsig#sha1",
            Some("saml-idp-key-1"),
            None,
        );
        assert_eq!(
            verify_saml_assertion(sha1_dig.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::UnsupportedAlgorithm
        );
    }

    #[test]
    fn enforces_audience_recipient_tenant_and_time_bounds() {
        let valid = valid_signed_assertion();

        // Wrong audience -> BindingMismatch
        let mut bad_aud = base_expectations();
        bad_aud.audience = "https://other-as.enterprise.example";
        assert_eq!(
            verify_saml_assertion(valid.as_bytes(), &keys(), &bad_aud, now()).unwrap_err(),
            SamlVerificationError::BindingMismatch
        );

        // Wrong recipient -> BindingMismatch
        let mut bad_rec = base_expectations();
        bad_rec.recipient = "https://evil.enterprise.example/acs";
        assert_eq!(
            verify_saml_assertion(valid.as_bytes(), &keys(), &bad_rec, now()).unwrap_err(),
            SamlVerificationError::BindingMismatch
        );

        // Expired assertion (past NotOnOrAfter + skew) -> Expired
        let past_expiry = parse_rfc3339_utc("2026-12-03T01:07:00Z").unwrap();
        assert_eq!(
            verify_saml_assertion(valid.as_bytes(), &keys(), &base_expectations(), past_expiry)
                .unwrap_err(),
            SamlVerificationError::Expired
        );

        // Not yet valid (before NotBefore - skew) -> NotYetValid
        let too_early = parse_rfc3339_utc("2026-12-03T00:57:00Z").unwrap();
        assert_eq!(
            verify_saml_assertion(valid.as_bytes(), &keys(), &base_expectations(), too_early)
                .unwrap_err(),
            SamlVerificationError::NotYetValid
        );

        // Exact multi-tenant assertion accepted when configured, refused under SingleTenant
        let tenant_xml = sign_assertion(
            "_assert_tenant",
            ISSUER,
            "alice-saml-sub",
            AUDIENCE,
            RECIPIENT,
            Some("_req_12345"),
            Some("acme-corp-eu"),
            ISSUE,
            NOT_BEFORE,
            NOT_AFTER,
            AUTHN,
            false,
            ALG_RSA_SHA256,
            ALG_SHA256,
            Some("saml-idp-key-1"),
            None,
        );
        assert_eq!(
            verify_saml_assertion(tenant_xml.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::BindingMismatch
        );
        let mut tenant_exp = base_expectations();
        tenant_exp.tenant = TenantExpectation::Exact("acme-corp-eu");
        let verified_tenant =
            verify_saml_assertion(tenant_xml.as_bytes(), &keys(), &tenant_exp, now())
                .expect("exact matching tenant must verify");
        assert_eq!(
            verified_tenant.tenant().map(SamlTenantId::as_str),
            Some("acme-corp-eu")
        );
    }

    #[test]
    fn admits_valid_idp_metadata_and_rejects_expired_or_wrong_entity() {
        let cert_b64 = BASE64_STANDARD.encode(b"IDP-SIGNING-CERT-DER-BYTES");
        let md_xml = format!(
            concat!(
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{issuer}" validUntil="2027-01-01T00:00:00Z">"#,
                r#"<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
                r#"<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.enterprise.example/saml/sso"/>"#,
                r#"</md:IDPSSODescriptor>"#,
                r#"</md:EntityDescriptor>"#
            ),
            issuer = ISSUER,
            cert = cert_b64,
        );
        let admitted = admit_saml_idp_metadata(md_xml.as_bytes(), ISSUER, now())
            .expect("valid IdP metadata must admit");
        assert_eq!(admitted.entity_id(), ISSUER);
        assert_eq!(admitted.signing_cert_sha256s().len(), 1);
        assert_eq!(
            admitted.single_sign_on_locations(),
            &["https://idp.enterprise.example/saml/sso".to_owned()]
        );

        // Wrong entityID -> BindingMismatch
        assert_eq!(
            admit_saml_idp_metadata(
                md_xml.as_bytes(),
                "https://other-idp.enterprise.example",
                now()
            )
            .unwrap_err(),
            SamlVerificationError::BindingMismatch
        );

        // Past validUntil -> Expired
        let after_valid_until = parse_rfc3339_utc("2027-02-01T00:00:00Z").unwrap();
        assert_eq!(
            admit_saml_idp_metadata(md_xml.as_bytes(), ISSUER, after_valid_until).unwrap_err(),
            SamlVerificationError::Expired
        );

        // Unknown KeyDescriptor @use -> InvalidClaims
        let bad_use_md = md_xml.replace(r#"use="signing""#, r#"use="bogus""#);
        assert_eq!(
            admit_saml_idp_metadata(bad_use_md.as_bytes(), ISSUER, now()).unwrap_err(),
            SamlVerificationError::InvalidClaims
        );
    }

    #[test]
    fn enforces_closed_dsig_vocab_transform_order_decl_and_entity_strictness() {
        let valid = valid_signed_assertion();

        // 1. Reversed Transform order (exc-c14n before enveloped-signature) MUST fail closed.
        let swapped_transforms = valid.replace(
            r#"<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>"#,
            r#"<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms>"#,
        );
        assert_ne!(swapped_transforms, valid);
        assert_eq!(
            verify_saml_assertion(
                swapped_transforms.as_bytes(),
                &keys(),
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::UnsupportedAlgorithm
        );

        // 2. Unexpected KeyInfo child (RetrievalMethod) MUST fail closed.
        let retrieval_key_info = valid.replace(
            "<ds:KeyInfo><ds:KeyName>saml-idp-key-1</ds:KeyName></ds:KeyInfo>",
            r#"<ds:KeyInfo><ds:KeyName>saml-idp-key-1</ds:KeyName><ds:RetrievalMethod URI="https://evil.example/key"/></ds:KeyInfo>"#,
        );
        assert_ne!(retrieval_key_info, valid);
        assert_eq!(
            verify_saml_assertion(
                retrieval_key_info.as_bytes(),
                &keys(),
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::InvalidStructure
        );

        // 3. Duplicate / out-of-order / glued XML declaration pseudo-attributes MUST fail closed.
        for bad_decl in [
            r#"<?xml version="1.0"encoding="UTF-8"?>"#,
            r#"<?xml encoding="UTF-8" version="1.0"?>"#,
            r#"<?xml version="1.0" version="1.0"?>"#,
            r#"<?xml version="1.0" standalone="yes" encoding="UTF-8"?>"#,
        ] {
            let xml = format!("{bad_decl}{valid}");
            assert_eq!(
                verify_saml_assertion(xml.as_bytes(), &keys(), &base_expectations(), now())
                    .unwrap_err(),
                SamlVerificationError::MalformedXml,
                "bad XML decl must be refused: {bad_decl}"
            );
        }

        // 4. Signed numeric char ref (`&#+65;` / `&#x+41;`) MUST fail closed.
        let plus_char_ref = valid.replace("alice-saml-sub", "&#+65;lice");
        assert_eq!(
            verify_saml_assertion(
                plus_char_ref.as_bytes(),
                &keys(),
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::MalformedXml
        );

        // 5. Non-canonical uppercase host or explicit :443 in entityID / endpoint MUST fail closed.
        assert_eq!(
            validate_saml_entity_id("https://IDP.enterprise.example").unwrap_err(),
            SamlVerificationError::InvalidConfiguration
        );
        assert_eq!(
            validate_saml_entity_id("https://idp.enterprise.example:443").unwrap_err(),
            SamlVerificationError::InvalidConfiguration
        );
        assert_eq!(
            validate_https_endpoint("https://CLIENT.enterprise.example/saml/acs").unwrap_err(),
            SamlVerificationError::InvalidConfiguration
        );
        assert_eq!(
            validate_https_endpoint("https://client.enterprise.example/saml/../acs").unwrap_err(),
            SamlVerificationError::InvalidConfiguration
        );

        // 6. Inherited ancestor xmlns:saml inside <samlp:Response> must still canonicalize & verify!
        let inner_without_xmlns = valid.replacen(
            r#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#,
            "",
            1,
        );
        assert_ne!(inner_without_xmlns, valid);
        let response_with_inherited_ns = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_inh" Version="2.0" IssueInstant="{issue}" Destination="{rec}" InResponseTo="_req_12345">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                "{assertion}",
                r#"</samlp:Response>"#
            ),
            issue = ISSUE,
            rec = RECIPIENT,
            issuer = ISSUER,
            assertion = inner_without_xmlns,
        );
        let verified_inherited = verify_saml_assertion(
            response_with_inherited_ns.as_bytes(),
            &keys(),
            &base_expectations(),
            now(),
        )
        .expect("Exc-C14N must emit visibly utilized inherited xmlns:saml on <saml:Assertion>");
        assert_eq!(verified_inherited.subject().as_str(), "alice-saml-sub");

        // 7. Second stale AuthnStatement must fail max_authentication_age even if first is fresh.
        let unsigned_with_two_authns = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_two_authn" Version="2.0" IssueInstant="{issue}">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject><saml:NameID>alice-saml-sub</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData Recipient="{rec}" NotOnOrAfter="{after}" InResponseTo="_req_12345"/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}"/>"#,
                r#"<saml:AuthnStatement AuthnInstant="2026-12-02T00:00:00Z"/>"#,
                r#"</saml:Assertion>"#
            ),
            issue = ISSUE,
            issuer = ISSUER,
            rec = RECIPIENT,
            before = NOT_BEFORE,
            after = NOT_AFTER,
            aud = AUDIENCE,
            authn = AUTHN,
        );
        let parsed = parse_xml_strict(
            unsigned_with_two_authns.as_bytes(),
            MAX_SAML_ASSERTION_BYTES,
        )
        .unwrap();
        let c14n = canonicalize_exc_c14n(&parsed, &BTreeSet::new(), None).unwrap();
        let digest = sha256_bounded(&c14n, MAX_C14N_OUTPUT_BYTES).unwrap();
        let digest_b64 = BASE64_STANDARD.encode(digest.as_bytes());
        let signed_info = format!(
            concat!(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
                r##"<ds:Reference URI="#_assert_two_authn">"##,
                r#"<ds:Transforms>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<ds:DigestValue>{digest}</ds:DigestValue>"#,
                r#"</ds:Reference></ds:SignedInfo>"#
            ),
            digest = digest_b64,
        );
        let si_el = parse_xml_strict(signed_info.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
        let si_c14n = canonicalize_exc_c14n(&si_el, &BTreeSet::new(), None).unwrap();
        let kp = ring::signature::RsaKeyPair::from_pkcs8(
            &BASE64_STANDARD
                .decode(test_support::TEST_PRIVATE_KEY_PKCS8)
                .unwrap(),
        )
        .unwrap();
        let rng = ring::rand::SystemRandom::new();
        let mut sig_out = vec![0u8; kp.public().modulus_len()];
        kp.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &rng,
            &si_c14n,
            &mut sig_out,
        )
        .unwrap();
        let sig_b64 = BASE64_STANDARD.encode(&sig_out);
        let sig_block = format!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:KeyName>saml-idp-key-1</ds:KeyName></ds:KeyInfo></ds:Signature>"#
        );
        let signed_two_authns = unsigned_with_two_authns.replacen(
            "</saml:Issuer>",
            &format!("</saml:Issuer>{sig_block}"),
            1,
        );
        let mut age_exp = base_expectations();
        age_exp.max_authentication_age = Some(Duration::from_secs(300));
        assert_eq!(
            verify_saml_assertion(signed_two_authns.as_bytes(), &keys(), &age_exp, now())
                .unwrap_err(),
            SamlVerificationError::AuthenticationTooOld
        );

        // 8. Stray non-whitespace text inside <ds:SignedInfo> MUST fail InvalidStructure.
        let stray_text = valid.replace("<ds:SignatureMethod ", "smuggled-text<ds:SignatureMethod ");
        assert_ne!(stray_text, valid);
        assert_eq!(
            verify_saml_assertion(stray_text.as_bytes(), &keys(), &base_expectations(), now())
                .unwrap_err(),
            SamlVerificationError::InvalidStructure
        );

        // 9. Mismatched outer Response vs inner SubjectConfirmationData @InResponseTo MUST fail
        //    even when expectations.in_response_to is None!
        let mismatched_irt_response = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_irt_mm" Version="2.0" IssueInstant="{issue}" Destination="{rec}" InResponseTo="_different_req">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                "{assertion}",
                r#"</samlp:Response>"#
            ),
            issue = ISSUE,
            rec = RECIPIENT,
            issuer = ISSUER,
            assertion = valid,
        );
        let mut no_irt_exp = base_expectations();
        no_irt_exp.in_response_to = None;
        assert_eq!(
            verify_saml_assertion(
                mismatched_irt_response.as_bytes(),
                &keys(),
                &no_irt_exp,
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::BindingMismatch
        );

        // 10. Unimplemented <saml:Conditions> child (<saml:ProxyRestriction>) MUST fail closed.
        let sign_raw_assertion = |unsigned_xml: &str, id: &str| -> String {
            let parsed =
                parse_xml_strict(unsigned_xml.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
            let c14n = canonicalize_exc_c14n(&parsed, &BTreeSet::new(), None).unwrap();
            let digest = sha256_bounded(&c14n, MAX_C14N_OUTPUT_BYTES).unwrap();
            let digest_b64 = BASE64_STANDARD.encode(digest.as_bytes());
            let signed_info = format!(
                concat!(
                    r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                    r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                    r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
                    r##"<ds:Reference URI="#{id}">"##,
                    r#"<ds:Transforms>"#,
                    r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
                    r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                    r#"</ds:Transforms>"#,
                    r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                    r#"<ds:DigestValue>{digest}</ds:DigestValue>"#,
                    r#"</ds:Reference></ds:SignedInfo>"#
                ),
                id = id,
                digest = digest_b64,
            );
            let si_el = parse_xml_strict(signed_info.as_bytes(), MAX_SAML_ASSERTION_BYTES).unwrap();
            let si_c14n = canonicalize_exc_c14n(&si_el, &BTreeSet::new(), None).unwrap();
            let mut sig_out = vec![0u8; kp.public().modulus_len()];
            kp.sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &rng,
                &si_c14n,
                &mut sig_out,
            )
            .unwrap();
            let sig_b64 = BASE64_STANDARD.encode(&sig_out);
            let sig_block = format!(
                r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:KeyName>saml-idp-key-1</ds:KeyName></ds:KeyInfo></ds:Signature>"#
            );
            unsigned_xml.replacen("</saml:Issuer>", &format!("</saml:Issuer>{sig_block}"), 1)
        };

        let unsigned_proxy_cond = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_proxy_cond" Version="2.0" IssueInstant="{issue}">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject><saml:NameID>alice-saml-sub</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData Recipient="{rec}" NotOnOrAfter="{after}" InResponseTo="_req_12345"/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>"#,
                r#"<saml:ProxyRestriction Count="0"/>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}"/>"#,
                r#"</saml:Assertion>"#
            ),
            issue = ISSUE,
            issuer = ISSUER,
            rec = RECIPIENT,
            before = NOT_BEFORE,
            after = NOT_AFTER,
            aud = AUDIENCE,
            authn = AUTHN,
        );
        let signed_proxy_cond = sign_raw_assertion(&unsigned_proxy_cond, "_assert_proxy_cond");
        assert_eq!(
            verify_saml_assertion(
                signed_proxy_cond.as_bytes(),
                &keys(),
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::InvalidClaims
        );

        // 11. Non-entity <saml:Issuer @Format> MUST fail InvalidClaims per SAML 2.0 §2.2.5.
        let unsigned_bad_issuer_fmt = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_bad_issfmt" Version="2.0" IssueInstant="{issue}">"#,
                r#"<saml:Issuer Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{issuer}</saml:Issuer>"#,
                r#"<saml:Subject><saml:NameID>alice-saml-sub</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData Recipient="{rec}" NotOnOrAfter="{after}" InResponseTo="_req_12345"/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}"/>"#,
                r#"</saml:Assertion>"#
            ),
            issue = ISSUE,
            issuer = ISSUER,
            rec = RECIPIENT,
            before = NOT_BEFORE,
            after = NOT_AFTER,
            aud = AUDIENCE,
            authn = AUTHN,
        );
        let signed_bad_issuer_fmt =
            sign_raw_assertion(&unsigned_bad_issuer_fmt, "_assert_bad_issfmt");
        assert_eq!(
            verify_saml_assertion(
                signed_bad_issuer_fmt.as_bytes(),
                &keys(),
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::InvalidClaims
        );

        // 12. Smuggled non-whitespace text inside <saml:Conditions> MUST fail InvalidStructure.
        let unsigned_cond_text = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_cond_text" Version="2.0" IssueInstant="{issue}">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject><saml:NameID>alice-saml-sub</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData Recipient="{rec}" NotOnOrAfter="{after}" InResponseTo="_req_12345"/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}">smuggled<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{authn}"/>"#,
                r#"</saml:Assertion>"#
            ),
            issue = ISSUE,
            issuer = ISSUER,
            rec = RECIPIENT,
            before = NOT_BEFORE,
            after = NOT_AFTER,
            aud = AUDIENCE,
            authn = AUTHN,
        );
        let signed_cond_text = sign_raw_assertion(&unsigned_cond_text, "_assert_cond_text");
        assert_eq!(
            verify_saml_assertion(
                signed_cond_text.as_bytes(),
                &keys(),
                &base_expectations(),
                now(),
            )
            .unwrap_err(),
            SamlVerificationError::InvalidStructure
        );
    }

    #[test]
    fn parse_rfc3339_utc_rejects_non_ascii_without_panicking_and_accepts_valid_utc() {
        let whole = parse_rfc3339_utc("2026-01-01T00:00:00Z")
            .expect("canonical UTC timestamp must parse");
        let frac = parse_rfc3339_utc("2026-01-01T00:00:00.123456789Z")
            .expect("UTC timestamp with nanosecond fraction must parse");
        assert_eq!(
            frac.duration_since(whole).expect("frac is after whole"),
            std::time::Duration::from_nanos(123_456_789)
        );

        // RH-5 planted negatives: non-ASCII UTF-8 bytes that preserve length
        // and separator positions (byte 19 splits U+00E9 in the first case)
        // must return InvalidTime rather than panicking on a char boundary.
        for bad in [
            "2026-01-01T00:00:0\u{00e9}Z",
            "2026-01-01T00:00:00.\u{1f980}Z",
            "20\u{00e9}-01-01T00:00:00Z",
            "2026-01-01T00:00:00+00:00",
        ] {
            assert_eq!(
                parse_rfc3339_utc(bad),
                Err(SamlVerificationError::InvalidTime),
                "timestamp {bad:?} must fail closed as InvalidTime"
            );
        }
    }
}
