//! Explicit challenge-driven HTTPS OAuth profile for controlled conformance harnesses.
//!
//! Unlike the static operator-pinned `FASTMCP_CONFORMANCE_OAUTH` profile (which
//! requires the issuer and authorization endpoint to be known before connecting),
//! a conformance harness such as `@modelcontextprotocol/conformance` behind a
//! local TLS terminator assigns ephemeral loopback ports per scenario and only
//! reveals the authorization server via HTTP 401 `WWW-Authenticate` and
//! RFC 9728 Protected Resource Metadata.
//!
//! This adapter-only profile preserves EVERY production security check in
//! `fastmcp-client`:
//! - HTTPS is required for resource, PRM, issuer, authorization, token, and
//!   registration endpoints (all 32 production HTTPS gates remain untouched).
//! - TLS verification is never disabled; per-role private CA PEMs are required.
//! - Only loopback issuer hosts (`localhost`, `127.0.0.1`, `::1`) explicitly
//!   listed in `allowed_issuer_hosts` can be admitted as `TrustedOAuthIssuer`.
//! - Requested scopes are bounded by `allowed_scopes` and follow MCP priority
//!   (`WWW-Authenticate` scope > PRM `scopes_supported` > omitted).
//! - HTTP 403 `insufficient_scope` challenges use the library's `ScopeStepUp`
//!   union accumulation and bounded retry cap (max 3 attempts, `NoScopeIncrease`
//!   stops loops immediately).
//! - Diagnostics never retain tokens, codes, secrets, headers, scopes, or raw
//!   peer bodies.

#![cfg_attr(test, allow(dead_code))]

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use asupersync::http::h1::{HttpClient as RawHttpClient, Method, RedirectPolicy, RetryPolicy};
use asupersync::tls::Certificate;
use fastmcp_client::http_auth::discovery::challenge::step_up::{
    InsufficientScopeChallenge, ScopeStepUp,
};
use fastmcp_client::http_auth::discovery::challenge::{
    ChallengedOAuthDiscovery, ResourceMetadataChallenge,
};
use fastmcp_client::http_auth::discovery::issuer::IssuerMetadataCause;
use fastmcp_client::http_auth::discovery::registration::NativeClientRegistration;
use fastmcp_client::http_auth::discovery::registration::metadata_document::{
    MetadataDocumentDiscovery, MetadataDocumentError, NativeClientMetadata,
};
use fastmcp_client::http_auth::discovery::registration::selection::NativeClientRegistrationChoice;
use fastmcp_client::http_auth::discovery::{
    OAuthDiscoveryError, OAuthDiscoveryPlan, TrustedOAuthIssuer,
};
use fastmcp_client::http_auth::driver::redirect::RedirectAuthorizationDriver;
use fastmcp_client::http_auth::driver::with_authorization_driver;
use fastmcp_client::http_auth::managed::{ManagedOAuthSession, OAuthSessionPolicy};
use fastmcp_client::http_auth::oauth::{OAuthClient, OAuthClientConfiguration, OAuthError};
use fastmcp_client::{ClientBuilder, ProtocolPolicy};
use fastmcp_core::{CanonicalHttpUrl, Cx};
use fastmcp_protocol::{ClientCapabilities, FINAL_PROTOCOL_VERSION, FinalRequestMeta};
use serde::Deserialize;
use serde_json::json;

use super::{
    GrantLease, INVALID, MAX_CONFIG_BYTES, MetadataConfiguration, default_timeout, parse_url,
    present, root,
};

pub(crate) const ENVIRONMENT: &str = "FASTMCP_CONFORMANCE_OAUTH_HARNESS";
const MAX_PROBE_BYTES: usize = 64 * 1024;
const MAX_STEP_UP_ATTEMPTS: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RegistrationMode {
    CimdOrPreregistered,
    CimdOrDcr,
}

/// Deliberately no Debug: carries private harness trust roots and settings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessConfiguration {
    preauthorized_redirect: bool,
    resource: String,
    registration_mode: RegistrationMode,
    #[serde(default, deserialize_with = "present")]
    preregistered_client_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    client_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    client_metadata: Option<MetadataConfiguration>,
    allowed_issuer_hosts: Vec<String>,
    #[serde(default)]
    allowed_scopes: Vec<String>,
    resource_root_pem: String,
    issuer_root_pem: String,
    authorization_root_pem: String,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
}

struct PreparedHarness {
    resource: CanonicalHttpUrl,
    mode: RegistrationMode,
    preregistered_client_id: Option<String>,
    client_name: Option<String>,
    client_metadata: Option<NativeClientMetadata>,
    allowed_issuer_hosts: Vec<String>,
    allowed_scopes: Vec<String>,
    resource_root: Certificate,
    issuer_root: Certificate,
    authorization_root: Certificate,
    timeout: Duration,
}

pub(crate) struct HarnessStepUp {
    endpoint: CanonicalHttpUrl,
    step_up: ScopeStepUp,
    allowed_issuer_hosts: Vec<String>,
    allowed_scopes: Vec<String>,
    resource_root: Certificate,
    authorization_root: Certificate,
    timeout: Duration,
}

pub(crate) struct HarnessAuthorization {
    pub(crate) builder: ClientBuilder,
    pub(crate) lease: GrantLease,
    pub(crate) step_up: Option<HarnessStepUp>,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn host_of(url: &CanonicalHttpUrl) -> Option<String> {
    let after_scheme = url.as_str().split_once("://")?.1;
    let authority = after_scheme.split('/').next()?;
    if authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let host = rest.split(']').next()?;
        return Some(format!("[{host}]"));
    }
    Some(
        authority
            .split(':')
            .next()
            .unwrap_or(authority)
            .to_ascii_lowercase(),
    )
}

fn origin_of(url: &CanonicalHttpUrl) -> Option<String> {
    let (scheme, rest) = url.as_str().split_once("://")?;
    let authority = rest.split('/').next()?;
    Some(format!("{scheme}://{authority}"))
}

fn path_prm_url(resource: &CanonicalHttpUrl) -> Option<CanonicalHttpUrl> {
    let origin = origin_of(resource)?;
    let path = resource.path();
    let suffix = if path == "/" { "" } else { path };
    CanonicalHttpUrl::parse(&format!(
        "{origin}/.well-known/oauth-protected-resource{suffix}"
    ))
    .ok()
}

fn root_prm_url(resource: &CanonicalHttpUrl) -> Option<CanonicalHttpUrl> {
    let origin = origin_of(resource)?;
    CanonicalHttpUrl::parse(&format!("{origin}/.well-known/oauth-protected-resource")).ok()
}

fn is_valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 256
        && scope.bytes().all(|byte| {
            byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
        })
}

impl PreparedHarness {
    fn parse(raw: &str, endpoint: &CanonicalHttpUrl) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > MAX_CONFIG_BYTES {
            return Err(INVALID.to_owned());
        }
        let config: HarnessConfiguration =
            serde_json::from_str(raw).map_err(|_| INVALID.to_owned())?;
        if !config.preauthorized_redirect || !(1..=900).contains(&config.timeout_seconds) {
            return Err(INVALID.to_owned());
        }
        let resource = parse_url(&config.resource)?;
        if &resource != endpoint || resource.scheme() != "https" {
            return Err(INVALID.to_owned());
        }
        if config.allowed_issuer_hosts.is_empty() || config.allowed_issuer_hosts.len() > 4 {
            return Err(INVALID.to_owned());
        }
        let mut allowed_issuer_hosts = Vec::with_capacity(config.allowed_issuer_hosts.len());
        for host in config.allowed_issuer_hosts {
            let lowered = host.to_ascii_lowercase();
            if !is_loopback_host(&lowered) {
                return Err(INVALID.to_owned());
            }
            if !allowed_issuer_hosts.contains(&lowered) {
                allowed_issuer_hosts.push(lowered);
            }
        }
        if config.allowed_scopes.len() > 32
            || config
                .allowed_scopes
                .iter()
                .any(|s| !is_valid_scope_token(s))
        {
            return Err(INVALID.to_owned());
        }
        match config.registration_mode {
            RegistrationMode::CimdOrPreregistered => {
                if config.preregistered_client_id.as_deref().is_none_or(|id| {
                    id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control)
                }) || config.client_name.is_some()
                {
                    return Err(INVALID.to_owned());
                }
            }
            RegistrationMode::CimdOrDcr => {
                if config.client_name.as_deref().is_none_or(|name| {
                    name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control)
                }) || config.preregistered_client_id.is_some()
                {
                    return Err(INVALID.to_owned());
                }
            }
        }
        let client_metadata = config
            .client_metadata
            .map(|metadata| {
                NativeClientMetadata::from_json(&metadata.url, metadata.document_json.as_bytes())
                    .map_err(|_| INVALID.to_owned())
            })
            .transpose()?;
        let resource_root =
            root(Some(&config.resource_root_pem))?.ok_or_else(|| INVALID.to_owned())?;
        let issuer_root = root(Some(&config.issuer_root_pem))?.ok_or_else(|| INVALID.to_owned())?;
        let authorization_root =
            root(Some(&config.authorization_root_pem))?.ok_or_else(|| INVALID.to_owned())?;
        Ok(Self {
            resource,
            mode: config.registration_mode,
            preregistered_client_id: config.preregistered_client_id,
            client_name: config.client_name,
            client_metadata,
            allowed_issuer_hosts,
            allowed_scopes: config.allowed_scopes,
            resource_root,
            issuer_root,
            authorization_root,
            timeout: Duration::from_secs(config.timeout_seconds),
        })
    }
}

fn tls_http_client(root_cert: &Certificate) -> RawHttpClient {
    RawHttpClient::builder()
        .redirect_policy(RedirectPolicy::None)
        .retry_policy(RetryPolicy::None)
        .no_proxy()
        .no_cookie_store()
        .max_body_size(MAX_PROBE_BYTES)
        .max_total_connections(1)
        .add_root_certificate(Certificate::from_der(root_cert.as_der().to_vec()))
        .build()
}

fn clone_cert(cert: &Certificate) -> Certificate {
    Certificate::from_der(cert.as_der().to_vec())
}

async fn probe_401_challenge(
    cx: &Cx,
    endpoint: &CanonicalHttpUrl,
    resource_root: &Certificate,
) -> Result<ResourceMetadataChallenge, String> {
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
            "_meta": FinalRequestMeta::new(ClientCapabilities::default()),
        },
    });
    let body = serde_json::to_vec(&envelope)
        .map_err(|_| "harness OAuth discovery probe encoding failed".to_owned())?;
    let client = tls_http_client(resource_root);
    let response = client
        .request_streaming(
            cx,
            Method::Post,
            endpoint.as_str(),
            vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                (
                    "Accept".to_owned(),
                    "application/json, text/event-stream".to_owned(),
                ),
                ("Accept-Encoding".to_owned(), "identity".to_owned()),
                (
                    "Mcp-Protocol-Version".to_owned(),
                    FINAL_PROTOCOL_VERSION.to_owned(),
                ),
                ("Mcp-Method".to_owned(), "server/discover".to_owned()),
                ("Connection".to_owned(), "close".to_owned()),
            ],
            body,
        )
        .await
        .map_err(|_| "harness OAuth challenge probe transport failed".to_owned())?;
    ResourceMetadataChallenge::from_response(
        endpoint.clone(),
        response.head.status,
        &response.head.headers,
    )
    .map_err(|_| "harness OAuth 401 challenge admission failed".to_owned())
}

#[derive(Deserialize)]
struct PrmInspection {
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Option<Vec<String>>,
}

async fn inspect_prm_for_harness(
    cx: &Cx,
    endpoint: &CanonicalHttpUrl,
    challenge: &ResourceMetadataChallenge,
    resource_root: &Certificate,
    issuer_root: &Certificate,
    allowed_issuer_hosts: &[String],
) -> Result<(Vec<TrustedOAuthIssuer>, Option<Vec<String>>), String> {
    let resource_origin =
        origin_of(endpoint).ok_or_else(|| "harness OAuth invalid resource origin".to_owned())?;
    let candidates: Vec<CanonicalHttpUrl> = if let Some(hint) = challenge.metadata_url() {
        if hint.scheme() != "https" || origin_of(hint).as_deref() != Some(resource_origin.as_str())
        {
            return Err("harness OAuth challenged metadata origin rejected".to_owned());
        }
        vec![hint.clone()]
    } else {
        let mut urls = Vec::new();
        if let Some(path_url) = path_prm_url(endpoint) {
            urls.push(path_url);
        }
        if let Some(root_url) = root_prm_url(endpoint)
            && !urls.contains(&root_url)
        {
            urls.push(root_url);
        }
        urls
    };

    let client = tls_http_client(resource_root);
    let mut prm_body: Option<Vec<u8>> = None;
    for candidate in candidates {
        let response = client
            .request(
                cx,
                Method::Get,
                candidate.as_str(),
                vec![
                    ("Accept".to_owned(), "application/json".to_owned()),
                    ("Accept-Encoding".to_owned(), "identity".to_owned()),
                    ("Connection".to_owned(), "close".to_owned()),
                ],
                Vec::new(),
            )
            .await
            .map_err(|_| "harness OAuth PRM transport failed".to_owned())?;
        if response.status == 200 {
            prm_body = Some(response.body);
            break;
        }
    }
    let body = prm_body.ok_or_else(|| "harness OAuth PRM metadata not found".to_owned())?;
    let parsed: PrmInspection =
        serde_json::from_slice(&body).map_err(|_| "harness OAuth PRM JSON invalid".to_owned())?;
    let mut issuers = Vec::new();
    for raw_issuer in parsed.authorization_servers {
        let Ok(parsed_url) = CanonicalHttpUrl::parse(&raw_issuer) else {
            continue;
        };
        if parsed_url.scheme() != "https"
            || parsed_url.has_userinfo()
            || parsed_url.query().is_some()
            || parsed_url.fragment().is_some()
        {
            continue;
        }
        let Some(host) = host_of(&parsed_url) else {
            continue;
        };
        if !allowed_issuer_hosts.iter().any(|allowed| allowed == &host) {
            continue;
        }
        let trusted = TrustedOAuthIssuer::new(raw_issuer)
            .and_then(|issuer| issuer.with_root_certificate(clone_cert(issuer_root)))
            .map_err(|_| "harness OAuth issuer trust setup failed".to_owned())?;
        issuers.push(trusted);
    }
    if issuers.is_empty() {
        return Err("harness OAuth PRM listed no allowed loopback HTTPS issuer".to_owned());
    }
    Ok((issuers, parsed.scopes_supported))
}

fn select_approved_scopes(
    scope_hint: Option<&str>,
    prm_scopes: Option<&[String]>,
    allowed_scopes: &[String],
) -> Result<Vec<String>, String> {
    let raw: Vec<String> = if let Some(hint) = scope_hint {
        hint.split(' ')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    } else if let Some(supported) = prm_scopes {
        if supported.is_empty() {
            Vec::new()
        } else {
            supported.to_vec()
        }
    } else {
        Vec::new()
    };
    let mut deduped = Vec::new();
    for scope in raw {
        if !is_valid_scope_token(&scope) || !allowed_scopes.iter().any(|a| a == &scope) {
            return Err("harness OAuth challenged scope is outside allowed policy".to_owned());
        }
        if !deduped.contains(&scope) {
            deduped.push(scope);
        }
    }
    Ok(deduped)
}

async fn drive_controlled_redirect(
    cx: &Cx,
    auth_url: CanonicalHttpUrl,
    allowed_issuer_hosts: &[String],
    auth_root: &Certificate,
    timeout: Duration,
) -> Result<(), OAuthError> {
    let base = auth_url
        .as_str()
        .split_once('?')
        .map_or(auth_url.as_str(), |(prefix, _)| prefix);
    let auth_endpoint =
        CanonicalHttpUrl::parse(base).map_err(|_| OAuthError::InvalidConfiguration)?;
    if auth_endpoint.scheme() != "https" {
        return Err(OAuthError::InvalidConfiguration);
    }
    let Some(host) = host_of(&auth_endpoint) else {
        return Err(OAuthError::InvalidConfiguration);
    };
    if !allowed_issuer_hosts.iter().any(|allowed| allowed == &host) {
        return Err(OAuthError::InvalidConfiguration);
    }
    let driver = RedirectAuthorizationDriver::new(auth_endpoint)?
        .with_timeout(timeout)?
        .with_extra_root_certificate(clone_cert(auth_root))?;
    driver.drive(cx, auth_url).await
}

fn is_cimd_unsupported_fallback(error: &MetadataDocumentError) -> bool {
    let MetadataDocumentError::Discovery(OAuthDiscoveryError::IssuerMetadataExhausted(failure)) =
        error
    else {
        return false;
    };
    let attempts = failure.attempts();
    !attempts.is_empty()
        && attempts.iter().all(|attempt| {
            matches!(
                attempt.cause(),
                IssuerMetadataCause::UnsupportedFlow | IssuerMetadataCause::NotFound
            )
        })
        && attempts
            .iter()
            .any(|attempt| attempt.cause() == IssuerMetadataCause::UnsupportedFlow)
}

async fn resolve_configuration(
    cx: &Cx,
    prepared: &PreparedHarness,
    challenge: ResourceMetadataChallenge,
    issuers: Vec<TrustedOAuthIssuer>,
    scopes: Vec<String>,
    prm_scopes: Option<&[String]>,
) -> Result<(OAuthClientConfiguration, Option<String>), String> {
    let discovery_timeout = prepared.timeout.min(Duration::from_secs(120));
    match prepared.mode {
        RegistrationMode::CimdOrDcr => {
            let client_name = prepared
                .client_name
                .clone()
                .ok_or_else(|| INVALID.to_owned())?;
            let registration = NativeClientRegistration::new(
                prepared.resource.clone(),
                issuers,
                client_name,
                scopes,
            )
            .map_err(|_| "harness OAuth DCR setup failed".to_owned())?
            .with_timeout(discovery_timeout)
            .map_err(|_| "harness OAuth DCR timeout invalid".to_owned())?
            .with_resource_root_certificate(clone_cert(&prepared.resource_root))
            .map_err(|_| "harness OAuth DCR resource root invalid".to_owned())?;
            let mut choice = NativeClientRegistrationChoice::new(registration);
            if let Some(metadata) = prepared.client_metadata.clone() {
                choice = choice
                    .with_metadata_document(metadata)
                    .map_err(|_| "harness OAuth CIMD selection setup failed".to_owned())?;
            }
            let resolved = choice
                .resolve(cx)
                .await
                .map_err(|_| "harness OAuth discovery or registration failed".to_owned())?;
            let client_id = resolved.client().client_id().to_owned();
            Ok((resolved.client().configuration().clone(), Some(client_id)))
        }
        RegistrationMode::CimdOrPreregistered => {
            let preregistered_id = prepared
                .preregistered_client_id
                .clone()
                .ok_or_else(|| INVALID.to_owned())?;
            let standard_prm = challenge.metadata_url().is_none()
                || challenge.metadata_url() == path_prm_url(&prepared.resource).as_ref();
            let scopes_in_prm = prm_scopes.is_none_or(|supported| {
                scopes
                    .iter()
                    .all(|scope| supported.iter().any(|s| s == scope))
            });
            if standard_prm
                && scopes_in_prm
                && let Some(metadata) = prepared.client_metadata.clone()
            {
                let cimd_plan = MetadataDocumentDiscovery::new(
                    prepared.resource.clone(),
                    issuers.clone(),
                    metadata.clone(),
                    scopes.clone(),
                )
                .map_err(|_| "harness OAuth CIMD plan invalid".to_owned())?
                .with_timeout(discovery_timeout)
                .map_err(|_| "harness OAuth CIMD timeout invalid".to_owned())?
                .with_resource_root_certificate(clone_cert(&prepared.resource_root))
                .map_err(|_| "harness OAuth CIMD resource root invalid".to_owned())?;
                match cimd_plan.discover(cx).await {
                    Ok(config) => return Ok((config, Some(metadata.client_id().to_owned()))),
                    Err(error) if is_cimd_unsupported_fallback(&error) => {}
                    Err(_) => return Err("harness OAuth CIMD discovery rejected".to_owned()),
                }
            }
            let has_scope_hint = challenge.scope_hint().is_some();
            let plan = OAuthDiscoveryPlan::new(
                prepared.resource.clone(),
                issuers,
                preregistered_id.clone(),
                scopes,
            )
            .map_err(|_| "harness OAuth discovery plan invalid".to_owned())?
            .with_timeout(discovery_timeout)
            .map_err(|_| "harness OAuth discovery timeout invalid".to_owned())?
            .with_resource_root_certificate(clone_cert(&prepared.resource_root))
            .map_err(|_| "harness OAuth discovery resource root invalid".to_owned())?;
            let mut challenged = ChallengedOAuthDiscovery::new(plan, challenge)
                .map_err(|_| "harness OAuth challenge binding failed".to_owned())?;
            if has_scope_hint {
                challenged = challenged
                    .with_approved_challenge_scopes()
                    .map_err(|_| "harness OAuth challenged scope approval failed".to_owned())?;
            }
            let config = challenged
                .discover(cx)
                .await
                .map_err(|_| "harness OAuth challenged discovery failed".to_owned())?;
            Ok((config, Some(preregistered_id)))
        }
    }
}

pub(crate) fn configure<'a>(
    cx: &'a Cx,
    endpoint: &'a CanonicalHttpUrl,
    builder: ClientBuilder,
    raw: &'a str,
) -> Pin<Box<dyn Future<Output = Result<HarnessAuthorization, String>> + 'a>> {
    Box::pin(configure_inner(cx, endpoint, builder, raw))
}

async fn configure_inner(
    cx: &Cx,
    endpoint: &CanonicalHttpUrl,
    mut builder: ClientBuilder,
    raw: &str,
) -> Result<HarnessAuthorization, String> {
    let prepared = PreparedHarness::parse(raw, endpoint)?;
    if builder.selected_protocol_plan().policy() != ProtocolPolicy::ModernOnly
        || builder.selected_protocol_plan().modern_post_target() != Some(endpoint.as_str())
    {
        return Err(INVALID.to_owned());
    }
    builder = builder
        .http_resource_root_certificate(
            prepared.resource.clone(),
            clone_cert(&prepared.resource_root),
        )
        .map_err(|_| INVALID.to_owned())?;

    let challenge = probe_401_challenge(cx, endpoint, &prepared.resource_root).await?;
    let (issuers, prm_scopes) = inspect_prm_for_harness(
        cx,
        endpoint,
        &challenge,
        &prepared.resource_root,
        &prepared.issuer_root,
        &prepared.allowed_issuer_hosts,
    )
    .await?;
    let scopes = select_approved_scopes(
        challenge.scope_hint(),
        prm_scopes.as_deref(),
        &prepared.allowed_scopes,
    )?;

    let single_issuer = issuers.first().cloned();
    let (configuration, resolved_client_id) = resolve_configuration(
        cx,
        &prepared,
        challenge,
        issuers,
        scopes.clone(),
        prm_scopes.as_deref(),
    )
    .await?;
    let timeout = prepared.timeout;
    let allowed_hosts = prepared.allowed_issuer_hosts.clone();
    let auth_root = clone_cert(&prepared.authorization_root);
    let grant = with_authorization_driver(
        cx,
        timeout,
        |launcher| async move {
            let client = OAuthClient::new(configuration);
            client
                .authorize(cx, move |url| launcher.launch(url))
                .await
                .map_err(|_| "harness OAuth login failed".to_owned())
        },
        |url| drive_controlled_redirect(cx, url, &allowed_hosts, &auth_root, timeout),
    )
    .await
    .map_err(|_| "harness OAuth authorization failed".to_owned())?;

    let lease = GrantLease {
        credential: grant.bearer_credential().clone(),
        managed_session: None,
        timeout,
    };
    lease.remaining()?;
    builder = builder.http_bearer_credential(lease.credential.clone());

    let step_up = if let (Some(issuer), Some(client_id)) = (single_issuer, resolved_client_id) {
        OAuthDiscoveryPlan::new(prepared.resource.clone(), vec![issuer], client_id, scopes)
            .and_then(|plan| plan.with_timeout(timeout.min(Duration::from_secs(120))))
            .and_then(|plan| {
                plan.with_resource_root_certificate(clone_cert(&prepared.resource_root))
            })
            .ok()
            .and_then(|plan| ScopeStepUp::new(plan, grant.scopes(), MAX_STEP_UP_ATTEMPTS).ok())
            .map(|step_up| HarnessStepUp {
                endpoint: endpoint.clone(),
                step_up,
                allowed_issuer_hosts: prepared.allowed_issuer_hosts,
                allowed_scopes: prepared.allowed_scopes,
                resource_root: prepared.resource_root,
                authorization_root: prepared.authorization_root,
                timeout,
            })
    } else {
        None
    };

    Ok(HarnessAuthorization {
        builder,
        lease,
        step_up,
    })
}

impl HarnessStepUp {
    /// Inspects an HTTP 403 `insufficient_scope` challenge for a failed MCP
    /// operation and runs the library's `ScopeStepUp` union upgrade when the
    /// challenged scopes are within `allowed_scopes` and increase the grant.
    pub(crate) fn upgrade_after_403<'a>(
        &'a mut self,
        cx: &'a Cx,
        current_lease: &'a GrantLease,
        method: &'a str,
        tool_name: Option<&'a str>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<GrantLease, String>> + 'a>> {
        Box::pin(self.upgrade_after_403_inner(cx, current_lease, method, tool_name, body))
    }

    async fn upgrade_after_403_inner(
        &mut self,
        cx: &Cx,
        current_lease: &GrantLease,
        method: &str,
        tool_name: Option<&str>,
        body: Vec<u8>,
    ) -> Result<GrantLease, String> {
        let auth_header = current_lease
            .credential
            .authorization_for_target(&self.endpoint)
            .ok_or_else(|| "OAuth credential unavailable for 403 step-up probe".to_owned())?;
        let mut headers = vec![
            ("Authorization".to_owned(), auth_header),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            (
                "Accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            ("Accept-Encoding".to_owned(), "identity".to_owned()),
            (
                "Mcp-Protocol-Version".to_owned(),
                FINAL_PROTOCOL_VERSION.to_owned(),
            ),
            ("Mcp-Method".to_owned(), method.to_owned()),
            ("Connection".to_owned(), "close".to_owned()),
        ];
        if let Some(name) = tool_name {
            headers.push(("Mcp-Name".to_owned(), name.to_owned()));
        }
        let client = tls_http_client(&self.resource_root);
        let response = client
            .request_streaming(cx, Method::Post, self.endpoint.as_str(), headers, body)
            .await
            .map_err(|_| "OAuth 403 step-up probe transport failed".to_owned())?;
        let challenge = InsufficientScopeChallenge::from_response(
            self.endpoint.clone(),
            response.head.status,
            &response.head.headers,
        )
        .map_err(|_| "OAuth 403 insufficient_scope challenge rejected".to_owned())?;

        let mut approved_additions = Vec::new();
        for scope in challenge.required_scopes() {
            if !self.allowed_scopes.iter().any(|allowed| allowed == scope) {
                return Err("OAuth 403 step-up requested unapproved scope".to_owned());
            }
            approved_additions.push(scope.clone());
        }
        let approved = self
            .step_up
            .approve(challenge, &approved_additions)
            .map_err(|_| "OAuth scope step-up refused by library policy".to_owned())?;

        let timeout = self.timeout;
        let allowed_hosts = self.allowed_issuer_hosts.clone();
        let auth_root = clone_cert(&self.authorization_root);
        let session: ManagedOAuthSession = with_authorization_driver(
            cx,
            timeout,
            |launcher| async move {
                approved
                    .authorize_managed(cx, OAuthSessionPolicy::default(), move |url| {
                        launcher.launch(url)
                    })
                    .await
                    .map_err(|_| "OAuth scope step-up login failed".to_owned())
            },
            |url| drive_controlled_redirect(cx, url, &allowed_hosts, &auth_root, timeout),
        )
        .await
        .map_err(|_| "OAuth scope step-up authorization failed".to_owned())?;

        let snapshot = session
            .credential(cx)
            .await
            .map_err(|_| "OAuth scope step-up credential unavailable".to_owned())?;
        let lease = GrantLease {
            credential: snapshot.credential().clone(),
            managed_session: Some(session),
            timeout,
        };
        lease.remaining()?;
        Ok(lease)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const TEST_ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";

    fn endpoint() -> CanonicalHttpUrl {
        parse_url("https://localhost:8443/mcp").unwrap()
    }

    fn base_config() -> Value {
        json!({
            "preauthorized_redirect": true,
            "resource": "https://localhost:8443/mcp",
            "registration_mode": "cimd_or_preregistered",
            "preregistered_client_id": "fastmcp-test-client",
            "allowed_issuer_hosts": ["localhost", "127.0.0.1"],
            "allowed_scopes": ["mcp:basic", "mcp:write"],
            "resource_root_pem": TEST_ROOT,
            "issuer_root_pem": TEST_ROOT,
            "authorization_root_pem": TEST_ROOT,
            "timeout_seconds": 30
        })
    }

    #[test]
    fn harness_configuration_rejects_cleartext_non_loopback_and_mode_mismatches() {
        assert!(PreparedHarness::parse(&base_config().to_string(), &endpoint()).is_ok());

        for (key, value) in [
            ("preauthorized_redirect", json!(false)),
            ("allowed_issuer_hosts", json!(["attacker.example.com"])),
            ("allowed_issuer_hosts", json!([])),
            ("resource", json!("https://localhost:9999/mcp")),
            ("client_name", json!("forbidden-in-preregistered")),
            ("preregistered_client_id", json!("")),
            ("allowed_scopes", json!(["bad scope"])),
            ("timeout_seconds", json!(0)),
        ] {
            let mut bad = base_config();
            bad[key] = value;
            assert!(
                PreparedHarness::parse(&bad.to_string(), &endpoint()).is_err(),
                "must reject invalid {key}"
            );
        }

        let mut cleartext = base_config();
        cleartext["resource"] = json!("http://localhost:8443/mcp");
        assert!(
            PreparedHarness::parse(
                &cleartext.to_string(),
                &parse_url("http://localhost:8443/mcp").unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn scope_selection_honors_priority_and_enforces_allowlist() {
        let allowed = vec!["mcp:basic".to_owned(), "mcp:write".to_owned()];
        assert_eq!(
            select_approved_scopes(Some("mcp:basic"), Some(&["mcp:write".to_owned()]), &allowed,)
                .unwrap(),
            vec!["mcp:basic".to_owned()]
        );
        assert_eq!(
            select_approved_scopes(
                None,
                Some(&["mcp:basic".to_owned(), "mcp:write".to_owned()]),
                &allowed
            )
            .unwrap(),
            vec!["mcp:basic".to_owned(), "mcp:write".to_owned()]
        );
        assert!(
            select_approved_scopes(None, None, &allowed)
                .unwrap()
                .is_empty()
        );
        assert!(select_approved_scopes(Some("mcp:admin"), None, &allowed).is_err());
    }
}
