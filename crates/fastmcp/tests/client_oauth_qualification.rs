//! End-to-end qualification of the `conformance_client` binary against a
//! controlled HTTPS test issuer and protected MCP resource server (#118).
//!
//! Covers:
//! 1. Authorized MCP requests (`server/discover`, `tools/list`, `tools/call`)
//!    actually reach the intended protected resource under both preregistered
//!    and full RFC 7591 DCR flows (with real TLS CA verification, PKCE S256,
//!    RFC 8707 `resource`, and RFC 9207 `iss`).
//! 2. Authorization denial (`access_denied`), cancellation / deadline expiry,
//!    access-token expiry (without silent re-login), invalid issuer (metadata,
//!    wrong callback `iss`, normalized trailing-slash `iss`), and mismatched
//!    resource (PRM and token response) all fail closed cleanly.
//! 3. HTTP 403 `insufficient_scope` step-up accumulates the `SEP-2350` scope
//!    union and reaches the protected tool with the upgraded token.
//! 4. Secret-canary assertions verify zero test secrets (auth codes, access
//!    tokens, refresh tokens, error descriptions, mismatched peer URLs, or
//!    protected tool payloads) leak into `conformance_client` stdout or stderr.

#[path = "../examples/conformance_oauth.rs"]
mod conformance_oauth;

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
use asupersync::tls::{CertificateChain, PrivateKey, TlsAcceptorBuilder};
use fastmcp_client::http_auth::discovery::registration::NATIVE_REGISTRATION_REDIRECT_URIS;
use fastmcp_client::{ClientBuilder, ClientProtocolPlan, ProtocolPolicy};
use fastmcp_core::CanonicalHttpUrl;
use fastmcp_core::crypto::sha256_bounded;
use fastmcp_protocol::FINAL_PROTOCOL_VERSION;
use serde_json::{Value, json};

const _: &str = conformance_oauth::ENVIRONMENT;

// TEST ONLY private 2020-2049 EC P-256 CA and localhost/127.0.0.1 leaf cert.
const ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
const LEAF: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
const KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";

const AUTH_CODE_CANARY: &str = "canary-auth-code-9f7e1a";
const ACCESS_TOKEN_1_CANARY: &str = "canary-access-token-4b2c8d";
const ACCESS_TOKEN_2_CANARY: &str = "canary-upgraded-token-7e5d2a";
const REFRESH_TOKEN_CANARY: &str = "canary-refresh-token-6a1f3e";
const TOOL_PAYLOAD_CANARY: &str = "canary-tool-result-payload-8812";

type TlsStream = asupersync::tls::TlsStream<TcpStream>;

#[derive(Clone)]
enum FixtureMode {
    Happy { require_dcr: bool },
    AuthorizationDenied { deny_description_canary: String },
    StallAtTokenEndpoint,
    ShortLivedExpiry,
    MetadataIssuerMismatch { bogus_issuer: String },
    CallbackWrongIssuer { bogus_iss: String },
    CallbackNormalizedIssuer,
    PrmResourceMismatch { bogus_resource: String },
    TokenResourceMismatch { bogus_resource: String },
    StepUpScopeUnion,
}

#[derive(Default)]
struct FixtureTelemetry {
    dcr_requests: AtomicUsize,
    authorize_requests: AtomicUsize,
    token_requests: AtomicUsize,
    authorized_mcp_requests: AtomicUsize,
    authorized_tool_calls: AtomicUsize,
    observed_scopes: Mutex<Vec<String>>,
    observed_tool_names: Mutex<Vec<String>>,
    observed_bearers: Mutex<Vec<String>>,
}

struct Request {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn encode_uri(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

fn decode_uri(value: &str) -> String {
    let mut bytes = value.bytes();
    let mut out = Vec::new();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let hi = char::from(bytes.next().unwrap_or(b'0'))
                    .to_digit(16)
                    .unwrap_or(0);
                let lo = char::from(bytes.next().unwrap_or(b'0'))
                    .to_digit(16)
                    .unwrap_or(0);
                u8::try_from(hi * 16 + lo).unwrap_or(0)
            }
            byte => byte,
        });
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(decode_uri(k), decode_uri(v));
        }
    }
    map
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(ALPHABET[usize::from(b0 >> 2)]));
        out.push(char::from(
            ALPHABET[usize::from(((b0 & 3) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[usize::from(((b1 & 15) << 2) | (b2 >> 6))],
            ));
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[usize::from(b2 & 63)]));
        }
    }
    out
}

async fn read_request<IO: AsyncRead + Unpin>(io: &mut IO) -> Option<Request> {
    let mut wire = Vec::new();
    let mut buf = [0_u8; 2048];
    let end = loop {
        let n = io.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        wire.extend_from_slice(&buf[..n]);
        if let Some(pos) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if wire.len() > 128 * 1024 {
            return None;
        }
    };
    let head = std::str::from_utf8(&wire[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let first: Vec<_> = lines.next()?.split(' ').collect();
    if first.len() != 3 {
        return None;
    }
    let method = first[0].to_owned();
    let target = first[1].to_owned();
    let mut headers = BTreeMap::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while wire.len() < end + content_len {
        let n = io.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        wire.extend_from_slice(&buf[..n]);
    }
    Some(Request {
        method,
        target,
        headers,
        body: wire[end..end + content_len].to_vec(),
    })
}

async fn write_response(stream: &mut TlsStream, status: u16, extra_headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len(),
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

struct RunningFixture {
    origin: String,
    resource: String,
    telemetry: Arc<FixtureTelemetry>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RunningFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Poke listener to unblock accept loop cleanly.
        if let Some(addr) = self.origin.strip_prefix("https://") {
            let _ = std::net::TcpStream::connect(addr);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_https_fixture(mode: FixtureMode) -> RunningFixture {
    let telemetry = Arc::new(FixtureTelemetry::default());
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let telemetry_bg = Arc::clone(&telemetry);
    let stop_bg = Arc::clone(&stop);

    let handle = std::thread::spawn(move || {
        let runtime = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().unwrap())
            .blocking_threads(0, 4)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("https://{}", listener.local_addr().unwrap());
            let resource = format!("{origin}/mcp");
            let issuer = format!("{origin}/as");
            let acceptor = TlsAcceptorBuilder::new(
                CertificateChain::from_pem(LEAF).unwrap(),
                PrivateKey::from_pem(KEY).unwrap(),
            )
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .unwrap();
            tx.send(origin.clone()).unwrap();

            let mut last_code_challenge: Option<String> = None;
            let mut last_scope = String::new();
            let mut issued_token_index: usize = 0;

            while !stop_bg.load(Ordering::SeqCst) {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    continue;
                };
                let Some(req) = read_request(&mut stream).await else {
                    continue;
                };
                let (path, query_str) = req
                    .target
                    .split_once('?')
                    .map_or((req.target.as_str(), ""), |(p, q)| (p, q));

                match (req.method.as_str(), path) {
                    ("GET", "/.well-known/oauth-protected-resource/mcp") => {
                        let prm_resource = match &mode {
                            FixtureMode::PrmResourceMismatch { bogus_resource } => {
                                bogus_resource.as_str()
                            }
                            _ => resource.as_str(),
                        };
                        let scopes_supported = match &mode {
                            FixtureMode::StepUpScopeUnion => json!(["mcp:profile"]),
                            _ => json!(["mcp:read"]),
                        };
                        let body = serde_json::to_vec(&json!({
                            "resource": prm_resource,
                            "authorization_servers": [issuer],
                            "scopes_supported": scopes_supported,
                        }))
                        .unwrap();
                        write_response(&mut stream, 200, "", &body).await;
                    }
                    ("GET", "/.well-known/oauth-authorization-server/as") => {
                        let advertised_issuer = match &mode {
                            FixtureMode::MetadataIssuerMismatch { bogus_issuer } => {
                                bogus_issuer.as_str()
                            }
                            _ => issuer.as_str(),
                        };
                        let mut meta = json!({
                            "issuer": advertised_issuer,
                            "authorization_endpoint": format!("{origin}/as/authorize"),
                            "token_endpoint": format!("{origin}/as/token"),
                            "response_types_supported": ["code"],
                            "grant_types_supported": ["authorization_code", "refresh_token"],
                            "code_challenge_methods_supported": ["S256"],
                            "token_endpoint_auth_methods_supported": ["none"],
                            "authorization_response_iss_parameter_supported": true,
                        });
                        if matches!(mode, FixtureMode::Happy { require_dcr: true }) {
                            meta["registration_endpoint"] = json!(format!("{origin}/as/register"));
                        }
                        let body = serde_json::to_vec(&meta).unwrap();
                        write_response(&mut stream, 200, "", &body).await;
                    }
                    ("POST", "/as/register") => {
                        telemetry_bg.dcr_requests.fetch_add(1, Ordering::SeqCst);
                        let req_json: Value = serde_json::from_slice(&req.body).unwrap();
                        assert_eq!(req_json["application_type"], "native");
                        assert_eq!(req_json["token_endpoint_auth_method"], "none");
                        let mut reg_resp = json!({
                            "client_id": "dcr-issued-native-client",
                            "application_type": "native",
                            "redirect_uris": NATIVE_REGISTRATION_REDIRECT_URIS,
                            "token_endpoint_auth_method": "none",
                            "grant_types": req_json["grant_types"],
                            "response_types": ["code"],
                        });
                        if let Some(scope) = req_json.get("scope") {
                            reg_resp["scope"] = scope.clone();
                        }
                        let body = serde_json::to_vec(&reg_resp).unwrap();
                        write_response(&mut stream, 201, "", &body).await;
                    }
                    ("GET", "/as/authorize") => {
                        telemetry_bg
                            .authorize_requests
                            .fetch_add(1, Ordering::SeqCst);
                        let fields = parse_form(query_str);
                        assert_eq!(
                            fields.get("code_challenge_method").map(String::as_str),
                            Some("S256")
                        );
                        assert_eq!(
                            fields.get("resource").map(String::as_str),
                            Some(resource.as_str())
                        );
                        last_code_challenge = fields.get("code_challenge").cloned();
                        last_scope = fields.get("scope").cloned().unwrap_or_default();
                        telemetry_bg
                            .observed_scopes
                            .lock()
                            .unwrap()
                            .push(last_scope.clone());
                        let redirect_uri = fields.get("redirect_uri").unwrap();
                        let state = fields.get("state").unwrap();

                        let location = match &mode {
                            FixtureMode::AuthorizationDenied {
                                deny_description_canary,
                            } => format!(
                                "{redirect_uri}?error=access_denied&error_description={}&state={}&iss={}",
                                encode_uri(deny_description_canary),
                                encode_uri(state),
                                encode_uri(&issuer),
                            ),
                            FixtureMode::CallbackWrongIssuer { bogus_iss } => format!(
                                "{redirect_uri}?code={}&state={}&iss={}",
                                encode_uri(AUTH_CODE_CANARY),
                                encode_uri(state),
                                encode_uri(bogus_iss),
                            ),
                            FixtureMode::CallbackNormalizedIssuer => format!(
                                "{redirect_uri}?code={}&state={}&iss={}",
                                encode_uri(AUTH_CODE_CANARY),
                                encode_uri(state),
                                encode_uri(&format!("{issuer}/")),
                            ),
                            _ => format!(
                                "{redirect_uri}?code={}&state={}&iss={}",
                                encode_uri(AUTH_CODE_CANARY),
                                encode_uri(state),
                                encode_uri(&issuer),
                            ),
                        };
                        write_response(
                            &mut stream,
                            302,
                            &format!("Location: {location}\r\n"),
                            b"",
                        )
                        .await;
                    }
                    ("POST", "/as/token") => {
                        telemetry_bg.token_requests.fetch_add(1, Ordering::SeqCst);
                        let fields = parse_form(&String::from_utf8_lossy(&req.body));
                        assert_eq!(
                            fields.get("code").map(String::as_str),
                            Some(AUTH_CODE_CANARY)
                        );
                        assert_eq!(
                            fields.get("resource").map(String::as_str),
                            Some(resource.as_str())
                        );
                        // Verify S256 PKCE verifier matches challenge.
                        let verifier = fields.get("code_verifier").unwrap();
                        let computed = base64url(
                            &sha256_bounded(verifier.as_bytes(), 1024)
                                .unwrap()
                                .into_bytes(),
                        );
                        assert_eq!(Some(computed), last_code_challenge);

                        if matches!(mode, FixtureMode::StallAtTokenEndpoint) {
                            // Hold socket open past the client's configured deadline.
                            std::thread::sleep(Duration::from_secs(4));
                            continue;
                        }

                        issued_token_index += 1;
                        let access_token = if issued_token_index == 1 {
                            ACCESS_TOKEN_1_CANARY
                        } else {
                            ACCESS_TOKEN_2_CANARY
                        };
                        let expires_in: u64 = if matches!(mode, FixtureMode::ShortLivedExpiry) {
                            1
                        } else {
                            300
                        };
                        let mut token_json = json!({
                            "access_token": access_token,
                            "token_type": "Bearer",
                            "expires_in": expires_in,
                            "refresh_token": REFRESH_TOKEN_CANARY,
                        });
                        if !last_scope.is_empty() {
                            token_json["scope"] = json!(last_scope);
                        }
                        if let FixtureMode::TokenResourceMismatch { bogus_resource } = &mode {
                            token_json["resource"] = json!(bogus_resource);
                        }
                        let body = serde_json::to_vec(&token_json).unwrap();
                        write_response(&mut stream, 200, "", &body).await;
                    }
                    ("POST", "/mcp") => {
                        let req_json: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                        let method_name = req_json
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let id = req_json.get("id").cloned().unwrap_or(json!(1));
                        let auth = req.headers.get("authorization").cloned();
                        let Some(bearer) = auth else {
                            let initial_scope = match &mode {
                                FixtureMode::StepUpScopeUnion => "mcp:basic",
                                _ => "mcp:read",
                            };
                            let www_auth = format!(
                                "WWW-Authenticate: Bearer scope=\"{initial_scope}\", resource_metadata=\"{origin}/.well-known/oauth-protected-resource/mcp\"\r\n"
                            );
                            write_response(
                                &mut stream,
                                401,
                                &www_auth,
                                br#"{"error":"invalid_token"}"#,
                            )
                            .await;
                            continue;
                        };

                        if matches!(mode, FixtureMode::ShortLivedExpiry) {
                            // Delay longer than expires_in=1 so local expiry fires before completion.
                            std::thread::sleep(Duration::from_millis(1400));
                        }

                        if matches!(mode, FixtureMode::StepUpScopeUnion)
                            && method_name == "tools/call"
                            && bearer == format!("Bearer {ACCESS_TOKEN_1_CANARY}")
                        {
                            let www_auth = format!(
                                "WWW-Authenticate: Bearer error=\"insufficient_scope\", scope=\"mcp:write\", resource_metadata=\"{origin}/.well-known/oauth-protected-resource/mcp\"\r\n"
                            );
                            write_response(
                                &mut stream,
                                403,
                                &www_auth,
                                br#"{"error":"insufficient_scope"}"#,
                            )
                            .await;
                            continue;
                        }

                        let bearer_valid = if matches!(mode, FixtureMode::StepUpScopeUnion) {
                            if method_name == "tools/call" {
                                bearer == format!("Bearer {ACCESS_TOKEN_2_CANARY}")
                            } else {
                                bearer == format!("Bearer {ACCESS_TOKEN_1_CANARY}")
                                    || bearer == format!("Bearer {ACCESS_TOKEN_2_CANARY}")
                            }
                        } else {
                            bearer == format!("Bearer {ACCESS_TOKEN_1_CANARY}")
                        };
                        if !bearer_valid {
                            write_response(
                                &mut stream,
                                401,
                                "",
                                br#"{"error":"invalid_token"}"#,
                            )
                            .await;
                            continue;
                        }

                        telemetry_bg
                            .authorized_mcp_requests
                            .fetch_add(1, Ordering::SeqCst);
                        telemetry_bg
                            .observed_bearers
                            .lock()
                            .unwrap()
                            .push(bearer);

                        let (status_code, reply_json) = match method_name {
                            "server/discover" => (
                                200,
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "resultType": "complete",
                                        "supportedVersions": [FINAL_PROTOCOL_VERSION],
                                        "capabilities": {"tools": {}},
                                        "ttlMs": 0,
                                        "cacheScope": "private",
                                        "_meta": {
                                            "io.modelcontextprotocol/serverInfo": {
                                                "name": "controlled-https-resource",
                                                "version": "1.0.0"
                                            }
                                        }
                                    }
                                }),
                            ),
                            "tools/list" => (
                                200,
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "resultType": "complete",
                                        "ttlMs": 0,
                                        "cacheScope": "private",
                                        "tools": [{
                                            "name": "intended_resource_probe",
                                            "description": "Controlled protected resource probe tool",
                                            "inputSchema": {"type": "object", "properties": {}}
                                        }]
                                    }
                                }),
                            ),
                            "tools/call" => {
                                telemetry_bg
                                    .authorized_tool_calls
                                    .fetch_add(1, Ordering::SeqCst);
                                if let Some(name) = req_json
                                    .pointer("/params/name")
                                    .and_then(Value::as_str)
                                {
                                    telemetry_bg
                                        .observed_tool_names
                                        .lock()
                                        .unwrap()
                                        .push(name.to_owned());
                                }
                                (
                                    200,
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "resultType": "complete",
                                            "content": [{"type": "text", "text": TOOL_PAYLOAD_CANARY}]
                                        }
                                    }),
                                )
                            }
                            _ => (
                                404,
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {"code": -32601, "message": "Method not found"}
                                }),
                            ),
                        };
                        let body = serde_json::to_vec(&reply_json).unwrap();
                        write_response(&mut stream, status_code, "", &body).await;
                    }
                    _ => {
                        write_response(&mut stream, 404, "", br#"{"error":"not_found"}"#).await;
                    }
                }
            }
        });
    });

    let origin = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let resource = format!("{origin}/mcp");
    RunningFixture {
        origin,
        resource,
        telemetry,
        stop,
        handle: Some(handle),
    }
}

fn run_conformance_client(resource: &str, harness_config: &Value) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_conformance_client"))
        .arg(resource)
        .env_remove("FASTMCP_CONFORMANCE_OAUTH")
        .env_remove("FASTMCP_CONFORMANCE_MANAGED_REFRESH")
        .env(
            "FASTMCP_CONFORMANCE_OAUTH_HARNESS",
            harness_config.to_string(),
        )
        .output()
        .expect("spawn conformance_client binary")
}

fn harness_cfg(resource: &str, dcr: bool, timeout_seconds: u64) -> Value {
    let mut cfg = json!({
        "preauthorized_redirect": true,
        "resource": resource,
        "allowed_issuer_hosts": ["127.0.0.1", "localhost"],
        "allowed_scopes": ["mcp:read", "mcp:basic", "mcp:write"],
        "resource_root_pem": ROOT,
        "issuer_root_pem": ROOT,
        "authorization_root_pem": ROOT,
        "timeout_seconds": timeout_seconds
    });
    if dcr {
        cfg["registration_mode"] = json!("cimd_or_dcr");
        cfg["client_name"] = json!("fastmcp-qualification-native");
    } else {
        cfg["registration_mode"] = json!("cimd_or_preregistered");
        cfg["preregistered_client_id"] = json!("fastmcp-qualification-client");
    }
    cfg
}

fn assert_no_secrets_leaked(output: &std::process::Output, extra_canaries: &[&str]) {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let base_canaries = [
        AUTH_CODE_CANARY,
        ACCESS_TOKEN_1_CANARY,
        ACCESS_TOKEN_2_CANARY,
        REFRESH_TOKEN_CANARY,
        TOOL_PAYLOAD_CANARY,
        "PRIVATE KEY",
    ];
    for canary in base_canaries.iter().chain(extra_canaries.iter()) {
        assert!(
            !combined.contains(canary),
            "secret canary {canary:?} leaked into conformance_client output:\n{combined}"
        );
    }
}

#[test]
fn authorized_request_reaches_intended_resource_and_redacts_secrets() {
    for require_dcr in [false, true] {
        let fixture = spawn_https_fixture(FixtureMode::Happy { require_dcr });
        let cfg = harness_cfg(&fixture.resource, require_dcr, 15);
        let output = run_conformance_client(&fixture.resource, &cfg);
        assert!(
            output.status.success(),
            "conformance_client failed (dcr={require_dcr}): stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fixture.telemetry.dcr_requests.load(Ordering::SeqCst),
            usize::from(require_dcr),
            "DCR count mismatch (require_dcr={require_dcr})"
        );
        assert_eq!(
            fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
            1
        );
        assert_eq!(fixture.telemetry.token_requests.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixture
                .telemetry
                .authorized_tool_calls
                .load(Ordering::SeqCst),
            1,
            "authorized tools/call must actually reach the intended protected resource"
        );
        assert_eq!(
            *fixture.telemetry.observed_tool_names.lock().unwrap(),
            vec!["intended_resource_probe".to_owned()]
        );
        assert!(
            fixture
                .telemetry
                .observed_bearers
                .lock()
                .unwrap()
                .iter()
                .all(|b| b == &format!("Bearer {ACCESS_TOKEN_1_CANARY}"))
        );
        assert_no_secrets_leaked(&output, &[]);
    }
}

#[test]
fn authorization_denial_fails_closed_without_token_or_resource_contact_or_secret_leak() {
    let deny_canary = "canary-deny-description-7741";
    let fixture = spawn_https_fixture(FixtureMode::AuthorizationDenied {
        deny_description_canary: deny_canary.to_owned(),
    });
    let cfg = harness_cfg(&fixture.resource, false, 15);
    let output = run_conformance_client(&fixture.resource, &cfg);
    assert!(!output.status.success(), "denial must fail closed");
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        1
    );
    assert_eq!(fixture.telemetry.token_requests.load(Ordering::SeqCst), 0);
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[deny_canary]);
}

#[test]
fn cancellation_and_deadline_abort_cleanly_without_secret_leak() {
    // 1. Pre-cancelled Cx in-process fails closed immediately without network contact.
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 4)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::for_testing();
        cx.set_cancel_requested(true);
        let endpoint = CanonicalHttpUrl::parse("https://127.0.0.1:9443/mcp").unwrap();
        let plan = ClientProtocolPlan::http(
            ProtocolPolicy::ModernOnly,
            Some(endpoint.clone()),
            None,
            None,
            "conformance-oauth".to_owned(),
            "conformance-fixture".to_owned(),
            "native-http".to_owned(),
            0,
            0,
            0,
        )
        .unwrap();
        let builder = ClientBuilder::new().protocol_plan(plan);
        let secret_config = json!({
            "preauthorized_redirect": true,
            "issuer": "https://127.0.0.1:9443/as",
            "authorization_endpoint": "https://127.0.0.1:9443/as/authorize",
            "token_endpoint": "https://127.0.0.1:9443/as/token",
            "resource": "https://127.0.0.1:9443/mcp",
            "client_id": "canary-cancelled-client-id",
            "scopes": ["mcp:read"],
            "timeout_seconds": 5
        });
        let outcome =
            conformance_oauth::configure(&cx, &endpoint, builder, Some(&secret_config.to_string()))
                .await;
        match outcome {
            Err(err) => assert!(!err.contains("canary-cancelled-client-id")),
            Ok((_, Some(lease))) => {
                let _ = lease.run(&cx, async { Ok(()) }).await;
                panic!("cancelled Cx must fail closed before returning a lease");
            }
            Ok((_, None)) => panic!("explicit OAuth config must never silently become anonymous"),
        }
    });

    // 2. Live binary hits tight timeout while /token stalls.
    let fixture = spawn_https_fixture(FixtureMode::StallAtTokenEndpoint);
    let cfg = harness_cfg(&fixture.resource, false, 2);
    let output = run_conformance_client(&fixture.resource, &cfg);
    assert!(!output.status.success(), "stalled /token must time out");
    assert_eq!(fixture.telemetry.token_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[]);
}

#[test]
fn expired_token_fails_closed_without_silent_relogin_or_secret_leak() {
    let fixture = spawn_https_fixture(FixtureMode::ShortLivedExpiry);
    let cfg = harness_cfg(&fixture.resource, false, 15);
    let output = run_conformance_client(&fixture.resource, &cfg);
    assert!(
        !output.status.success(),
        "expired access token must fail closed"
    );
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        1,
        "expired token must never trigger silent re-login"
    );
    assert_eq!(
        fixture
            .telemetry
            .authorized_tool_calls
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[]);
}

#[test]
fn invalid_issuer_rejected_at_metadata_and_callback_without_secret_leak() {
    // 1. Metadata issuer mismatch
    let meta_canary = "https://attacker-meta-canary-9182.example";
    let fixture = spawn_https_fixture(FixtureMode::MetadataIssuerMismatch {
        bogus_issuer: meta_canary.to_owned(),
    });
    let output = run_conformance_client(
        &fixture.resource,
        &harness_cfg(&fixture.resource, false, 15),
    );
    assert!(!output.status.success());
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[meta_canary]);

    // 2. Wrong callback iss parameter
    let iss_canary = "https://evil-iss-canary-4419.example";
    let fixture = spawn_https_fixture(FixtureMode::CallbackWrongIssuer {
        bogus_iss: iss_canary.to_owned(),
    });
    let output = run_conformance_client(
        &fixture.resource,
        &harness_cfg(&fixture.resource, false, 15),
    );
    assert!(!output.status.success());
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        1
    );
    assert_eq!(fixture.telemetry.token_requests.load(Ordering::SeqCst), 0);
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[iss_canary]);

    // 3. Normalized trailing-slash callback iss parameter
    let fixture = spawn_https_fixture(FixtureMode::CallbackNormalizedIssuer);
    let output = run_conformance_client(
        &fixture.resource,
        &harness_cfg(&fixture.resource, false, 15),
    );
    assert!(!output.status.success());
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        1
    );
    assert_eq!(fixture.telemetry.token_requests.load(Ordering::SeqCst), 0);
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[]);
}

#[test]
fn mismatched_resource_rejected_at_prm_and_token_without_secret_leak() {
    // 1. PRM resource mismatch
    let prm_canary = "https://wrong-prm-resource-canary-5501.example/mcp";
    let fixture = spawn_https_fixture(FixtureMode::PrmResourceMismatch {
        bogus_resource: prm_canary.to_owned(),
    });
    let output = run_conformance_client(
        &fixture.resource,
        &harness_cfg(&fixture.resource, false, 15),
    );
    assert!(!output.status.success());
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[prm_canary]);

    // 2. Token response resource mismatch
    let token_res_canary = "https://wrong-token-resource-canary-6602.example/mcp";
    let fixture = spawn_https_fixture(FixtureMode::TokenResourceMismatch {
        bogus_resource: token_res_canary.to_owned(),
    });
    let output = run_conformance_client(
        &fixture.resource,
        &harness_cfg(&fixture.resource, false, 15),
    );
    assert!(!output.status.success());
    assert_eq!(fixture.telemetry.token_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture
            .telemetry
            .authorized_mcp_requests
            .load(Ordering::SeqCst),
        0
    );
    assert_no_secrets_leaked(&output, &[token_res_canary]);
}

#[test]
fn step_up_scope_upgrade_reaches_protected_tool_with_scope_union_and_redacts_secrets() {
    let fixture = spawn_https_fixture(FixtureMode::StepUpScopeUnion);
    let cfg = harness_cfg(&fixture.resource, false, 15);
    let output = run_conformance_client(&fixture.resource, &cfg);
    assert!(
        output.status.success(),
        "step-up flow must succeed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture.telemetry.authorize_requests.load(Ordering::SeqCst),
        2
    );
    let scopes = fixture.telemetry.observed_scopes.lock().unwrap().clone();
    assert_eq!(scopes[0], "mcp:basic");
    let second_tokens: Vec<&str> = scopes[1].split(' ').collect();
    assert!(
        second_tokens.contains(&"mcp:basic") && second_tokens.contains(&"mcp:write"),
        "re-authorization must request SEP-2350 scope union, got {scopes:?}"
    );
    assert_eq!(
        fixture
            .telemetry
            .authorized_tool_calls
            .load(Ordering::SeqCst),
        1
    );
    assert_no_secrets_leaked(&output, &[]);
}
